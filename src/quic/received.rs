//! The outermost layer over each socket of the client's endpoint: it records what quinn receives,
//! and changes nothing. It counts the datagrams in QUIC's long header form, keeps a reading of the
//! clocks from the last receive call that brought a datagram in the short header form, and records
//! the last silence of the whole endpoint that had a sleep in it.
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
//! The layer sits over the mask and the protection, so it reads each datagram as quinn does. The
//! client's mask unmasks every datagram it receives.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use super::CLIENT_IDLE_TIMEOUT;
use super::clocks::{Clocks, Reading, SLEEP_IN_A_SILENCE};
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// What every socket's layer records, shared by all of them.
#[derive(Clone)]
pub(crate) struct Received(Arc<Shared>);

struct Shared {
    /// The datagrams in the long header form.
    long: AtomicU64,
    stamps: Mutex<Stamps>,
    clocks: Arc<dyn Clocks>,
}

/// A silence of the whole endpoint, with a sleep in it, from one receive call that brought a short
/// header to the next.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gap {
    /// The reading of the receive before the silence.
    pub(crate) began: Reading,
    /// The reading of the receive that ended it.
    pub(crate) ended: Reading,
}

/// The readings of the receives of short headers.
#[derive(Clone, Copy, Debug, Default)]
struct Stamps {
    /// The reading of the last one.
    last: Option<Reading>,
    /// The last silence of [`CLIENT_IDLE_TIMEOUT`] or more between two of them with
    /// [`SLEEP_IN_A_SILENCE`] or more slept.
    gap: Option<Gap>,
}

impl Stamps {
    /// A receive call brought a short header at `now`.
    fn stamp(&mut self, now: Reading) {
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
}

/// `inner` under the layer that records into `received`.
pub(super) fn recorded(
    inner: Arc<dyn AsyncUdpSocket>,
    received: Received,
) -> Arc<dyn AsyncUdpSocket> {
    Arc::new(Recorded { inner, received })
}

/// A socket whose received datagrams are recorded. Everything else is the inner socket's.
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
fn forms(buf: &[u8], meta: &RecvMeta) -> (u64, u64) {
    let entry = buf.get(..meta.len).unwrap_or(buf);
    let (mut long, mut short) = (0, 0);
    for datagram in entry.chunks(meta.stride.max(1)) {
        match datagram.first() {
            Some(byte) if byte & crate::gate::LONG_HEADER_FORM != 0 => long += 1,
            Some(_) => short += 1,
            None => {}
        }
    }
    (long, short)
}

impl AsyncUdpSocket for Recorded {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let entries = std::task::ready!(self.inner.poll_recv(cx, bufs, metas))?;
        let (long, short) = bufs
            .iter()
            .zip(metas.iter())
            .take(entries)
            .map(|(buf, meta)| forms(buf, meta))
            .fold((0, 0), |(long, short), (l, s)| (long + l, short + s));
        if long > 0 {
            self.received.0.long.fetch_add(long, Ordering::Relaxed);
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
mod tests {
    use super::*;

    fn meta(len: usize, stride: usize) -> RecvMeta {
        RecvMeta {
            len,
            stride,
            ..RecvMeta::default()
        }
    }

    /// A datagram is in the long header form when its first bit is set and in the short header
    /// form otherwise, and each datagram of a joined entry counts on its own.
    #[test]
    fn each_datagram_counts_by_its_form() {
        assert_eq!(forms(&[0xc0, 1, 2], &meta(3, 3)), (1, 0));
        assert_eq!(forms(&[0x40, 1, 2], &meta(3, 3)), (0, 1));
        assert_eq!(forms(&[0xc0, 1, 0x40, 1, 0xe0], &meta(5, 2)), (2, 1));
        assert_eq!(forms(&[0xc0, 1, 2, 3], &meta(0, 0)), (0, 0));
    }

    /// A silence of the idle timeout or more with 10 s of sleep or more in it is recorded as a gap,
    /// and kept until a later one; a long awake silence, a short silence with a sleep, and a long
    /// silence with less sleep are not.
    #[test]
    fn a_silence_with_a_sleep_in_it_is_recorded() {
        use std::time::Duration;

        use crate::quic::clocks::tests::at;
        let origin = tokio::time::Instant::now();
        let mut stamps = Stamps::default();
        stamps.stamp(at(origin, 0, 0));
        // 35 s awake.
        stamps.stamp(at(origin, 35, 0));
        // 20 s, of which 15 s slept.
        stamps.stamp(at(origin, 40, 15));
        assert!(stamps.gap.is_none());
        // 30 s, of which 25 s slept.
        stamps.stamp(at(origin, 45, 40));
        let gap = stamps.gap.expect("a gap");
        assert_eq!(gap.began.awake(), origin + Duration::from_secs(40));
        assert_eq!(gap.ended.awake(), origin + Duration::from_secs(45));
        // Received at once after the wake, as datagrams held through the sleep are: the gap stays.
        stamps.stamp(at(origin, 45, 40));
        assert_eq!(
            stamps.gap.expect("the gap").began.awake(),
            gap.began.awake()
        );
        // An hour slept replaces it.
        stamps.stamp(at(origin, 46, 3640));
        assert_eq!(
            stamps.gap.expect("a later gap").began.awake(),
            origin + Duration::from_secs(45)
        );
        // 40 s with half a second slept.
        let mut stamps = Stamps::default();
        stamps.stamp(at(origin, 0, 0));
        let half = Reading::new(
            origin + Duration::from_millis(39_500),
            Some(Duration::from_secs(40)),
        );
        stamps.stamp(half);
        assert!(stamps.gap.is_none());
    }

    /// The least sleep in a recorded gap is the keep-alive interval: a silence of 35 s with 9 s
    /// slept is not recorded, and one with 10 s slept is.
    #[test]
    fn a_gap_needs_ten_seconds_of_sleep() {
        use crate::quic::clocks::tests::at;
        let origin = tokio::time::Instant::now();
        let mut stamps = Stamps::default();
        stamps.stamp(at(origin, 0, 0));
        stamps.stamp(at(origin, 26, 9));
        assert!(stamps.gap.is_none(), "9 s slept");
        stamps.stamp(at(origin, 51, 19));
        let gap = stamps.gap.expect("10 s slept");
        assert_eq!(gap.began.slept_until(gap.ended).as_secs(), 10);
    }
}
