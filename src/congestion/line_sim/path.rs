//! The modelled path: its limits, its loss and the scenario that sets them.

use std::time::Duration;

use super::copied::LossRule;
use super::report::{nanos, to_f64, to_u64};

/// A token bucket without a queue: a packet that finds too few tokens is
/// dropped.
#[derive(Debug, Clone, Copy)]
pub(super) struct Policer {
    /// Bytes per second.
    pub(super) rate: f64,
    /// The bucket depth in bytes.
    pub(super) depth: f64,
}

/// A first-in first-out queue drained at a fixed rate, which drops a packet
/// that does not fit.
#[derive(Debug, Clone, Copy)]
pub(super) struct Queue {
    /// Bytes per second.
    pub(super) rate: f64,
    /// The most bytes the queue holds.
    pub(super) limit: f64,
}

/// Loss in episodes: the path is quiet or lossy, each for a time drawn from an
/// exponential distribution with the given mean, and in the lossy state it
/// drops each packet with the given share.
#[derive(Debug, Clone, Copy)]
pub(super) struct Episodes {
    pub(super) quiet: Duration,
    pub(super) lossy: Duration,
    pub(super) share: f64,
}

/// A handshake: `flights` flights of `packets` packets, and nothing more
/// until `bulk`, when the bulk data begins. The first flight goes at the
/// start; each further one goes when an ACK of a packet of the one before it
/// arrives, as the server's flights follow the client's. The sender is
/// app-limited in between. With one flight, every ACK of the handshake
/// arrives in one batch and no sample interval closes before the bulk data.
#[derive(Debug, Clone, Copy)]
pub(super) struct Handshake {
    pub(super) packets: u64,
    pub(super) flights: u64,
    pub(super) bulk: Duration,
}

/// A span in which the path drops every packet.
#[derive(Debug, Clone, Copy)]
pub(super) struct Outage {
    /// When it starts, or with `in_probe` the earliest time it may start.
    pub(super) at: Duration,
    pub(super) length: Duration,
    /// Whether it starts at the first moment from `at` on at which a probe
    /// holds its window, so that it falls into a base-loss reading.
    pub(super) in_probe: bool,
}

/// One simulated run.
#[derive(Debug, Clone, Copy)]
pub(super) struct Scenario {
    /// The round-trip time without any queue, half of it each way.
    pub(super) rtt: Duration,
    /// The share of packets the path drops at random, after the policer and
    /// the queue.
    pub(super) drop_share: f64,
    /// Changes of `drop_share`: from each second given, the share given.
    pub(super) drop_steps: &'static [(u64, f64)],
    pub(super) episodes: Option<Episodes>,
    pub(super) outage: Option<Outage>,
    pub(super) policer: Option<Policer>,
    pub(super) queue: Option<Queue>,
    /// Simulated seconds.
    pub(super) seconds: u64,
    /// Seconds at the start that the means leave out.
    pub(super) warmup: u64,
    /// Bytes per packet, which is also the MTU the controller is built with.
    pub(super) packet: u16,
    /// ACKs reach the sender at multiples of this time.
    pub(super) ack_batch: Duration,
    /// Each ACK batch arrives up to this much after its multiple of
    /// `ack_batch`, by an amount fixed per batch and seed. Without it every
    /// RTT sample of a path without a queue is a multiple of `ack_batch`, a
    /// sample equal to the minimum comes every few batches, the minimum never
    /// expires and no probe starts. On a real path the samples differ by
    /// microseconds and the probe starts every 10 s.
    pub(super) ack_jitter: Duration,
    pub(super) loss_rule: LossRule,
    /// A steady gain in per mille that the test sets again after every ACK
    /// batch, or `None` to leave the gain to the controller.
    pub(super) pinned_gain: Option<u64>,
    /// Prints the controller's state after every ACK batch and every
    /// congestion event before this time, to read a start packet by packet.
    pub(super) trace_until: Duration,
    /// Runs the controller as it was before it read the base loss: the bound
    /// of `BaseLoss` at zero, so the base loss is always zero, no early probe,
    /// and the startup's one-interval exit from its first packet.
    pub(super) before: bool,
    /// Sets `BaseLoss::bound` when `before` is not set. Only the two
    /// scenarios that read `LINE_SIM_BOUND_PPM` set it, so an exported
    /// variable does not change what an asserted scenario tests.
    pub(super) bound_ppm: Option<u64>,
    /// Ends the run once the window reaches this many bytes.
    pub(super) stop_window: Option<u64>,
    /// Ends the run once this many bytes have arrived at the receiver, as a
    /// transfer of a file of that size ends.
    pub(super) transfer: Option<u64>,
    /// The peer's flow control in its simplest form: no packet goes out while
    /// in-flight data plus the packet would be above this many bytes, and the
    /// sender is then app-limited, as quinn reports a sender blocked by flow
    /// control.
    pub(super) client_window: Option<u64>,
    /// A handshake in its simplest form; see [`Handshake`].
    pub(super) handshake: Option<Handshake>,
    /// The sender has no data from the first time to the second: it is
    /// app-limited, and in-flight data drains. The keep-alive of this crate's
    /// transport settings is not modelled, so a span under its 20 s default
    /// is what a scenario can trust.
    pub(super) idle: Option<(Duration, Duration)>,
    /// With `idle`, the bytes to arrive after the idle span ends whose
    /// transfer time [`Report::resumed_transfer`] gives.
    pub(super) resumed_transfer: Option<u64>,
    /// Changes of `rtt`: from each second given, the round-trip time given,
    /// for the packets sent from then on. A packet sent later must not arrive
    /// earlier, so a test changes the RTT only while nothing is in flight.
    pub(super) rtt_steps: &'static [(u64, Duration)],
    /// The packets with these numbers are dropped on the path whatever else
    /// happens to them.
    pub(super) drop_packets: &'static [u64],
    /// A recorded sequence of fates, one byte per packet, `b'0'` for a packet
    /// the path dropped: the n-th packet that passes the policer and the queue
    /// meets the n-th byte from `trace_start` on, and the sequence starts again
    /// at its end.
    pub(super) trace: Option<&'static [u8]>,
    pub(super) trace_start: usize,
    /// How many packets in a row meet each byte of `trace`: with 2 or more,
    /// the recorded runs are that many times longer, as loss that follows
    /// time and not packets would be at that many times the recorded rate.
    pub(super) trace_stretch: usize,
    pub(super) seed: u64,
}

impl Scenario {
    /// A path of `rtt_ms` that drops `drop_share` of the packets, with no rate
    /// limit, run for 60 s and measured from 10 s.
    pub(super) fn new(rtt_ms: u64, drop_share: f64, seed: u64) -> Self {
        Self {
            rtt: Duration::from_millis(rtt_ms),
            drop_share,
            drop_steps: &[],
            episodes: None,
            outage: None,
            policer: None,
            queue: None,
            seconds: 60,
            warmup: 10,
            packet: 1436,
            ack_batch: Duration::from_millis(2),
            ack_jitter: Duration::from_micros(100),
            loss_rule: LossRule::Ours,
            pinned_gain: None,
            trace_until: Duration::ZERO,
            before: false,
            bound_ppm: None,
            stop_window: None,
            transfer: None,
            client_window: None,
            handshake: None,
            idle: None,
            resumed_transfer: None,
            rtt_steps: &[],
            drop_packets: &[],
            trace: None,
            trace_start: 0,
            trace_stretch: 1,
            seed,
        }
    }

    /// Adds a policer of `mbps` megabits per second and `depth` bytes.
    pub(super) fn policer(mut self, mbps: f64, depth: f64) -> Self {
        self.policer = Some(Policer {
            rate: mbps * 1e6 / 8.0,
            depth,
        });
        self
    }

    /// Adds a queue drained at `mbps` megabits per second that holds `limit`
    /// bytes.
    pub(super) fn queue(mut self, mbps: f64, limit: f64) -> Self {
        self.queue = Some(Queue {
            rate: mbps * 1e6 / 8.0,
            limit,
        });
        self
    }

    /// Whether the recorded sequence drops the `n`-th packet that reaches it,
    /// counted from zero; `false` without a sequence. The sequence is read
    /// from `trace_start`, each of its bytes holds for `trace_stretch` packets
    /// in a row, and it starts again at its end.
    pub(super) fn traced_drop(&self, n: usize) -> bool {
        self.trace.is_some_and(|trace| {
            let at = self.trace_start + n / self.trace_stretch.max(1);
            trace[at % trace.len()] == b'0'
        })
    }

    /// The same scenario on the controller as it was before it read the base
    /// loss.
    pub(super) fn before(mut self) -> Self {
        self.before = true;
        self
    }
}

/// xorshift64*, seeded.
pub(super) struct Rng(pub(super) u64);

impl Rng {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    /// A number in [0, 1).
    #[allow(clippy::as_conversions, clippy::cast_precision_loss)]
    pub(super) fn unit(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let x = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (x >> 11) as f64 / (1u64 << 53) as f64
    }

    /// A time drawn from an exponential distribution with mean `mean`, in
    /// nanoseconds, and at least one.
    pub(super) fn exponential(&mut self, mean: Duration) -> u64 {
        to_u64(-(1.0 - self.unit()).ln() * to_f64(nanos(mean))).max(1)
    }
}

/// splitmix64: a number fixed by `x`, for the arrival offset of an ACK batch.
pub(super) fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}
