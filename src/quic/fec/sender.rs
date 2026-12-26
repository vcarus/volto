//! The flow as this end sends it: the framing of its sources, its bursts and the repairs they
//! send. A [`Sender`] lives under its flow's sender lock (`super::flows::Shared`).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::ceiling::Bucket;
use super::flows::{BURST_TIME, FIRST_AGE};
use super::trailer::{Direction, Fields, Kind, TRAILER_LEN, frame, frame_from};
use crate::fec::{Encoder, Window, add};
use crate::quic::obfuscation::Keys;
use crate::quicapi::AsyncUdpSocket;
use crate::quicapi::udp::Transmit;

/// Adds `delta` to `now`, halving `delta` on overflow so burst and quiet-repair deadlines clamp
/// cleanly instead of panicking under `overflow-checks = true`.
fn saturating_deadline(now: Instant, mut delta: Duration) -> Instant {
    if let Some(target) = now.checked_add(delta) {
        return target;
    }
    while !delta.is_zero() {
        delta /= 2;
        if let Some(target) = now.checked_add(delta) {
            return target;
        }
    }
    now
}

/// The socket a source went out through, and where to; a burst's repairs follow its last source.
struct Route {
    socket: Arc<dyn AsyncUdpSocket>,
    destination: SocketAddr,
    src_ip: Option<IpAddr>,
}

/// Borrowed view of [`Route`] passed to [`Sender::sent`] so the socket `Arc` is cloned only when a
/// new burst opens or the socket changed.
pub(super) struct RouteRef<'a> {
    pub(super) socket: &'a Arc<dyn AsyncUdpSocket>,
    pub(super) destination: SocketAddr,
    pub(super) src_ip: Option<IpAddr>,
}

impl RouteRef<'_> {
    fn to_owned(&self) -> Route {
        Route {
            socket: self.socket.clone(),
            destination: self.destination,
            src_ip: self.src_ip,
        }
    }
}

/// The sender's fields of `flows::Counts`.
#[derive(Default, Clone, Copy)]
pub(super) struct SenderCounts {
    pub(super) sources_sent: u64,
    pub(super) sources_protected: u64,
    pub(super) sources_over: u64,
    pub(super) bursts_closed: u64,
    pub(super) repairs_sent: u64,
    pub(super) repairs_extra: u64,
    pub(super) repairs_refused: u64,
    pub(super) covered: u64,
}

/// What a sender's timer waits for: an open burst, or the repairs its close left for the flow
/// going quiet. A source cancels the second before it can open a burst.
pub(super) struct Pending {
    /// When the timer acts: the burst's close, or the quiet repairs.
    due: Instant,
    /// The route of the burst's last source, which its repairs take.
    route: Route,
    /// The bytes of the burst's sources that its repairs may still take without draining the
    /// ceiling.
    paid: usize,
    stage: Stage,
}

enum Stage {
    /// The burst is open and takes every source.
    Open,
    /// The burst is closed and left these repairs for the flow going quiet.
    Quiet(Window),
}

/// The repairs of one call, framed in the sender's `scratch`.
struct Framed {
    /// The length of each on the wire, 0 when there are none: its trailer and a body as long as
    /// the longest source of its window.
    each: usize,
    /// The sources their window covers.
    size: u8,
    /// How many are not extra; they come before the extra ones.
    ordinary: usize,
}

/// The flow as this end sends it.
pub(super) struct Sender {
    /// The flow's number, which every trailer this end sends names.
    number: u16,
    /// The fields key of every flow of the table.
    keys: Arc<Keys>,
    /// The keys of what this end sends on the flow.
    sending: Direction,
    /// The repairs a full burst plans, 0..=32; with 0 no burst opens.
    pub(super) repairs: u8,
    /// Whether outgoing datagrams carry a 14-byte trailer; false while dormant at `R = 0`.
    pub(super) framing: bool,
    /// How old a source may be at a close for the repairs to cover it.
    pub(super) age: Duration,
    /// The sequence number of the next source.
    next: u32,
    encoder: Encoder,
    pending: Option<Pending>,
    pub(super) ceiling: Bucket,
    /// The repairs of a close, or of the flow going quiet, with their trailers, kept so that a
    /// close allocates nothing once it has grown to the largest.
    scratch: Vec<u8>,
    counts: SenderCounts,
    /// Congestion-controller watch notified when an active protected flow crosses its ceiling into
    /// unprotected sending (D150).
    watch: Option<Arc<crate::congestion::Watch>>,
    /// Whether this sender has opened a protected burst under the current ceiling span, so a
    /// ceiling cutoff fires the unprotected-transition handoff only after real FEC protection.
    protected_under_ceiling: bool,
}

impl Sender {
    /// The bytes of room in the encoder's symbols, then in the buffer a close frames its repairs
    /// in, for the test that weighs a flow.
    pub(super) fn room(&self) -> (usize, usize) {
        (self.encoder.symbol_room(), self.scratch.capacity())
    }

    /// Snapshot of this sender's counts.
    pub(super) fn counts(&self) -> SenderCounts {
        self.counts
    }

    /// The sender of flow `number`, which frames under the fields key of `keys` and the keys of
    /// `sending`, and plans `repairs` per full burst until the peer asks otherwise.
    pub(super) fn new(number: u16, keys: Arc<Keys>, sending: Direction, repairs: u8) -> Self {
        Self {
            number,
            keys,
            sending,
            repairs,
            framing: true,
            age: FIRST_AGE,
            next: 0,
            encoder: Encoder::default(),
            pending: None,
            ceiling: Bucket::new(),
            scratch: Vec::new(),
            counts: SenderCounts::default(),
            watch: None,
            protected_under_ceiling: false,
        }
    }

    /// Attaches the connection's congestion-controller watch so ceiling cutoffs can hand off to
    /// base-loss probing (D150).
    pub(super) fn set_watch(&mut self, watch: Option<Arc<crate::congestion::Watch>>) {
        self.watch = watch;
    }

    fn note_ceiling_over(&mut self) {
        note_ceiling_over(&mut self.protected_under_ceiling, &self.watch);
    }

    /// Turns outgoing wire framing on or off. Turning it off drops any open burst or pending quiet
    /// repairs so nothing framed is emitted after returning. Resuming from paused advances `next`
    /// by one so a post-wakeup repair window never reaches back into pre-dormancy sources the
    /// receiver cleared.
    pub(super) fn set_framing(&mut self, active: bool) {
        if !active {
            if let Some(Pending {
                stage: Stage::Open, ..
            }) = self.pending.take()
            {
                let _ = self.encoder.close(super::now(), self.age);
            }
            self.protected_under_ceiling = false;
        } else if !self.framing {
            self.next = add(self.next, 1);
        }
        self.framing = active;
    }

    /// The keys of what this end sends on the flow, for the layer's tests.
    #[cfg(test)]
    pub(super) fn sending(&self) -> &Direction {
        &self.sending
    }

    /// Sets the next sequence number, for wraparound tests.
    #[cfg(test)]
    pub(super) fn set_next(&mut self, next: u32) {
        self.next = next;
    }

    /// Whether a burst or quiet repair is pending, for tests.
    #[cfg(test)]
    pub(super) fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Frames in place the source that `buf` holds from `start` on, under the sequence number `n`
    /// places after [`Sender::next`]. Nothing is consumed: [`Sender::sent`] does that once the
    /// socket took the transmit.
    pub(super) fn frame_source(&self, n: u32, buf: &mut Vec<u8>, start: usize) {
        let fields = Fields {
            flow: self.number,
            seq: add(self.next, n),
            kind: Kind::Source,
        };
        frame_from(&self.keys, &self.sending, buf, start, fields);
    }

    /// Takes the sources of a transmit that `route` carried, framed from `next` on: consumes
    /// their sequence numbers and drains the ceiling. A source opens a burst only while R is above
    /// 0 and the flow is not over the ceiling; an open burst takes every source until it closes.
    /// Any source cancels the repairs the last close left for the flow going quiet.
    ///
    /// Returns whether a burst opened, so that the caller wakes the flow's timer to close it on
    /// time.
    pub(super) fn sent<'a>(
        &mut self,
        datagrams: impl Iterator<Item = &'a [u8]>,
        route: RouteRef<'_>,
        now: Instant,
    ) -> bool {
        let mut opened = false;
        // An open burst's repairs go through the socket of its last source, so a burst that one of
        // these sources fills sends them through `route`.
        if let Some(Pending {
            route: last,
            stage: Stage::Open,
            ..
        }) = &mut self.pending
        {
            if !Arc::ptr_eq(&last.socket, route.socket) {
                last.socket = route.socket.clone();
            }
            last.destination = route.destination;
            last.src_ip = route.src_ip;
        }
        for datagram in datagrams {
            self.pending
                .take_if(|pending| matches!(pending.stage, Stage::Quiet(_)));
            let over = self.ceiling.drain(datagram.len(), now);
            if over {
                self.note_ceiling_over();
            }
            if self.pending.is_none() && self.repairs > 0 && !over {
                self.encoder.open(self.repairs);
                self.protected_under_ceiling = true;
                self.pending = Some(Pending {
                    due: saturating_deadline(now, BURST_TIME),
                    route: route.to_owned(),
                    paid: 0,
                    stage: Stage::Open,
                });
                opened = true;
            }
            if let Some(pending) = &mut self.pending {
                pending.paid = pending.paid.saturating_add(datagram.len());
                self.encoder.push(self.next, datagram, now);
                self.counts.sources_protected = self.counts.sources_protected.saturating_add(1);
                if self.encoder.is_full() {
                    self.send_pending(now);
                }
            } else if over {
                self.counts.sources_over = self.counts.sources_over.saturating_add(1);
            }
            self.next = add(self.next, 1);
            self.counts.sources_sent = self.counts.sources_sent.saturating_add(1);
        }
        opened && self.pending.is_some()
    }

    /// When the timer has work: the open burst's close, or the repairs the last close left for the
    /// flow going quiet.
    pub(super) fn due(&self) -> Option<Instant> {
        self.pending.as_ref().map(|pending| pending.due)
    }

    /// Sends what is pending if it is due at `now`.
    pub(super) fn send_if_due(&mut self, now: Instant) {
        if self.due().is_some_and(|due| due <= now) {
            self.send_pending(now);
        }
    }

    /// Sends the pending repairs at `now`: those of the open burst, which it closes, or those its
    /// close left for the flow going quiet. A close that leaves quiet repairs holds them due one
    /// age after `now`, the age it used for its window.
    fn send_pending(&mut self, now: Instant) {
        let Some(mut pending) = self.pending.take() else {
            return;
        };
        let (window, quiet) = match pending.stage {
            Stage::Open => {
                self.counts.bursts_closed = self.counts.bursts_closed.saturating_add(1);
                self.encoder.close(now, self.age)
            }
            Stage::Quiet(window) => (window, None),
        };
        let framed = self.frame_repairs(&window);
        self.transmit(&pending.route, &framed, &mut pending.paid, now);
        self.pending = quiet.map(|window| Pending {
            due: saturating_deadline(now, self.age),
            stage: Stage::Quiet(window),
            ..pending
        });
    }

    /// Frames the repairs of `window` into `scratch`, each followed by its trailer.
    fn frame_repairs(&mut self, window: &Window) -> Framed {
        self.scratch.clear();
        let mut framed = Framed {
            each: 0,
            size: 0,
            ordinary: 0,
        };
        for repair in self.encoder.repairs(window) {
            // The length field goes into the trailer, so a repair is as long on the wire as the
            // longest source of its window.
            let (length, body) = repair.symbol.split_at(2);
            let kind = Kind::Repair {
                size: repair.size,
                index: repair.index,
                length: [length[0], length[1]],
            };
            let fields = Fields {
                flow: self.number,
                seq: repair.first,
                kind,
            };
            frame(&self.keys, &self.sending, body, fields, &mut self.scratch);
            (framed.each, framed.size) = (body.len() + TRAILER_LEN, repair.size);
            framed.ordinary = framed.ordinary.saturating_add(usize::from(!repair.extra));
        }
        framed
    }

    /// Sends the repairs framed in `scratch` through `route` at `now`, as one transmit of equal
    /// segments where the socket takes several. A repair the socket refuses is counted and dropped.
    /// The bodies of those the socket takes are paid from `paid` as far as it goes, and drain the
    /// ceiling by the rest (`super::ceiling`). They go out whatever the bucket holds: a drain that
    /// finds it short puts the flow over the ceiling, so no burst opens after this one until it
    /// refills, and the ceiling's bound allows for the one burst.
    fn transmit(&mut self, route: &Route, framed: &Framed, paid: &mut usize, now: Instant) {
        let each = framed.each;
        if each == 0 {
            return;
        }
        let batch = each.saturating_mul(route.socket.max_transmit_segments().max(1));
        let mut before = 0;
        for contents in self.scratch.chunks(batch) {
            let count = contents.len() / each;
            let transmit = Transmit {
                destination: route.destination,
                ecn: None,
                contents,
                segment_size: (count > 1).then_some(each),
                src_ip: route.src_ip,
            };
            let ordinary = framed.ordinary.saturating_sub(before).min(count);
            let extra = u64::try_from(count.saturating_sub(ordinary)).unwrap_or(u64::MAX);
            before = before.saturating_add(count);
            let bodies = count.saturating_mul(each.saturating_sub(TRAILER_LEN));
            let count = u64::try_from(count).unwrap_or(u64::MAX);
            if route.socket.try_send(&transmit).is_ok() {
                if bodies > *paid && self.ceiling.drain(bodies.saturating_sub(*paid), now) {
                    note_ceiling_over(&mut self.protected_under_ceiling, &self.watch);
                }
                *paid = paid.saturating_sub(bodies);
                self.counts.repairs_sent = self.counts.repairs_sent.saturating_add(count);
                self.counts.repairs_extra = self.counts.repairs_extra.saturating_add(extra);
                self.counts.covered = self
                    .counts
                    .covered
                    .saturating_add(count.saturating_mul(u64::from(framed.size)));
            } else {
                self.counts.repairs_refused = self.counts.repairs_refused.saturating_add(count);
            }
        }
    }
}

#[cfg_attr(test, allow(unreachable_pub))]
pub(crate) fn note_ceiling_over(
    protected_under_ceiling: &mut bool,
    watch: &Option<Arc<crate::congestion::Watch>>,
) {
    if *protected_under_ceiling {
        *protected_under_ceiling = false;
        if let Some(watch) = watch {
            watch.note_unprotected_transition();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, IoSliceMut};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;
    use crate::quic::fec::trailer::Origin;
    use crate::quicapi::UdpPoller;
    use crate::quicapi::udp::RecvMeta;

    #[derive(Debug)]
    struct StubSocket {
        allow_send: bool,
    }

    impl AsyncUdpSocket for StubSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unimplemented!()
        }

        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            if self.allow_send {
                Ok(())
            } else {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
        }

        fn poll_recv(
            &self,
            _: &mut Context,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            unimplemented!()
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
        }
    }

    /// Every `SenderCounts` telemetry counter saturates at `u64::MAX` instead of overflowing
    /// across protected sources, ceiling-over sources, closed bursts, sent/extra/covered repairs,
    /// and refused repairs.
    #[test]
    fn sender_counts_saturate_at_u64_max() {
        let keys = Arc::new(Keys::derive(&[7u8; 32]));
        let mut sender = Sender::new(
            1,
            keys.clone(),
            Direction::new(&keys, 42, Origin::Server),
            2,
        );
        sender.counts = SenderCounts {
            sources_sent: u64::MAX,
            sources_protected: u64::MAX,
            sources_over: u64::MAX,
            bursts_closed: u64::MAX,
            repairs_sent: u64::MAX,
            repairs_extra: u64::MAX,
            repairs_refused: u64::MAX,
            covered: u64::MAX,
        };

        let ok_sock: Arc<dyn AsyncUdpSocket> = Arc::new(StubSocket { allow_send: true });
        let err_sock: Arc<dyn AsyncUdpSocket> = Arc::new(StubSocket { allow_send: false });
        let dest = SocketAddr::from(([127, 0, 0, 1], 4433));
        let now = Instant::now();

        // Protected burst close with accepted repairs (including extra quiet-style repairs).
        let payload = [0xab; 64];
        sender.sent(
            std::iter::once(&payload[..]),
            RouteRef {
                socket: &ok_sock,
                destination: dest,
                src_ip: None,
            },
            now,
        );
        sender.send_if_due(now + BURST_TIME);

        // Protected burst close with refused repairs.
        sender.sent(
            std::iter::once(&payload[..]),
            RouteRef {
                socket: &err_sock,
                destination: dest,
                src_ip: None,
            },
            now + BURST_TIME,
        );
        sender.send_if_due(now + BURST_TIME + BURST_TIME);

        // Ceiling-over source when budget is zero.
        sender.ceiling.set(0, 0, now + BURST_TIME + BURST_TIME);
        sender.sent(
            std::iter::once(&payload[..]),
            RouteRef {
                socket: &ok_sock,
                destination: dest,
                src_ip: None,
            },
            now + BURST_TIME + BURST_TIME,
        );

        let counts = sender.counts();
        assert_eq!(counts.sources_sent, u64::MAX);
        assert_eq!(counts.sources_protected, u64::MAX);
        assert_eq!(counts.sources_over, u64::MAX);
        assert_eq!(counts.bursts_closed, u64::MAX);
        assert_eq!(counts.repairs_sent, u64::MAX);
        assert_eq!(counts.repairs_extra, u64::MAX);
        assert_eq!(counts.repairs_refused, u64::MAX);
        assert_eq!(counts.covered, u64::MAX);
    }
}
