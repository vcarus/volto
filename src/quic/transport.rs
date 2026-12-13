//! The QUIC transport parameters, the stream allowance a connection is granted and the gate that
//! records its authentication.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use anyhow::{Context, Result};

use crate::config::CongestionControl;
use crate::congestion::LOSS_TIME_THRESHOLD;
use crate::quicapi::{self, IdleTimeout, VarInt};

#[cfg(doc)]
use super::reload::server_config;

/// The QUIC transport parameters, from `[limits]` plus the memory bounds.
///
/// Split out from [`server_config`] so it can be asserted on without a certificate: these are the
/// numbers that decide both what a legitimate client gets and what an attacker can make this
/// process hold.
pub(super) fn transport_config(limits: &crate::config::Limits) -> Result<quicapi::TransportConfig> {
    let mut transport = quicapi::TransportConfig::default();

    // Deliberately *not* `limits.max_streams_bidi`: that is what an authenticated connection gets,
    // and it is granted in one step by [`admit_configured_streams`] the first time a request on the
    // connection passes the credentials check. What goes into the transport parameters is the small
    // allowance a peer that has proved nothing starts on; see [`INITIAL_BIDI_STREAMS`].
    transport.max_concurrent_bidi_streams(VarInt::from_u32(initial_bidi_streams(limits)));

    // Stated rather than inherited: HTTP/3 needs three of these and quinn's default allows a
    // hundred; see [`MAX_PEER_UNI_STREAMS`].
    transport.max_concurrent_uni_streams(VarInt::from_u32(MAX_PEER_UNI_STREAMS));

    // Deliberately *not* [`CONNECTION_RECEIVE_WINDOW`], for the same reason as the stream allowance
    // above: what a peer that has proved nothing may make this process hold, raised by
    // [`admit_configured_streams`]; see [`INITIAL_CONNECTION_RECEIVE_WINDOW`].
    transport.receive_window(INITIAL_CONNECTION_RECEIVE_WINDOW);

    // A deliberate raise above quinn's own default, sized against the production path's
    // bandwidth-delay product; the case for the number, and why it is not a memory decision, is in
    // [`STREAM_RECEIVE_WINDOW`].
    transport.stream_receive_window(STREAM_RECEIVE_WINDOW);

    // Exactly what quinn already defaults to, set here rather than inherited so the arithmetic
    // quoted against it cannot go stale; see [`SEND_WINDOW`].
    transport.send_window(SEND_WINDOW);

    // The other two buffers an unauthenticated peer can fill, pinned at quinn's own values for the
    // same reason as the window above them; see [`DATAGRAM_RECEIVE_BUFFER`] and
    // [`CRYPTO_BUFFER_SIZE`].
    transport.datagram_receive_buffer_size(Some(DATAGRAM_RECEIVE_BUFFER));
    transport.crypto_buffer_size(CRYPTO_BUFFER_SIZE);

    transport.max_idle_timeout(Some(
        IdleTimeout::try_from(limits.max_idle_timeout())
            .context("limits.max_idle_timeout is out of range for QUIC")?,
    ));
    // `None` when the operator set 0, which switches keep-alives off entirely.
    transport.keep_alive_interval(limits.keep_alive_interval());

    // Seeds the loss-recovery timers until the first RTT sample arrives. At quinn's 333 ms default
    // a handshake packet lost on the way waits about a second to be resent; an operator who has
    // read `rtt_ms` off the connection logs can cut that to the path's scale instead.
    transport.initial_rtt(limits.initial_rtt());

    // quinn clamps this up to 1200 silently; `Config::validate` rejects anything below instead, so
    // a typo is reported rather than quietly corrected.
    transport.initial_mtu(limits.initial_mtu);
    if limits.mtu_discovery {
        // Everything except the search ceiling stays at quinn's defaults. A size is only ever
        // adopted by probing it, and a lost probe is not a congestion signal. A path that delivers
        // single probes at a size it cannot carry under load is the exception, and it is why the
        // default ceiling sits below quinn's (`DEFAULT_MTU_UPPER_BOUND`, D81). `Config::validate`
        // already rejected a written ceiling above the 1472 bytes IPv4 leaves of an Ethernet frame;
        // the accessor resolves an absent one.
        let mut mtud = quicapi::MtuDiscoveryConfig::default();
        mtud.upper_bound(limits.mtu_upper_bound());
        mtud.black_hole_cooldown(BLACK_HOLE_COOLDOWN);
        transport.mtu_discovery_config(Some(mtud));
    } else {
        // Stops the upward search, so packets start at `initial_mtu` and are never probed larger:
        // spec §5.4's conservative setting for a path that black-holes large packets, where a
        // stable small MTU beats an optimistic large one. It is not a hard pin;
        // `Limits::mtu_discovery` says why.
        transport.mtu_discovery_config(None);
    }

    // QUIC datagram support stays at quinn's default (enabled), which is what makes
    // `max_datagram_frame_size` appear in our transport parameters. What a session does with the
    // datagrams once they are received is CONNECT-UDP's own bound, `INBOUND_QUEUE_DEPTH`; what the
    // transport holds before that is [`DATAGRAM_RECEIVE_BUFFER`] above.

    // A packet is declared lost by its age alone, so a packet that arrives a few milliseconds late
    // is not sent again; see [`LOSS_PACKET_THRESHOLD`] here and `LOSS_TIME_THRESHOLD` in
    // `src/congestion/mod.rs`.
    transport.packet_threshold(LOSS_PACKET_THRESHOLD);
    transport.time_threshold(LOSS_TIME_THRESHOLD);

    transport.congestion_controller_factory(congestion_factory(limits.congestion_control));

    Ok(transport)
}

/// The QUIC transport parameters of a client (D139).
///
/// The server's defaults are the base, so the controller, the loss thresholds, the MTU settings and
/// the send window of the upload direction are the server's own. These differ:
///
/// * the server may open no bidirectional stream, because HTTP/3 gives it none (RFC 9114 §6.1);
/// * the two receive windows, which set the download ceiling; see [`CLIENT_STREAM_RECEIVE_WINDOW`];
/// * the idle timeout and the keep-alive; see [`CLIENT_IDLE_TIMEOUT`] and
///   [`CLIENT_KEEP_ALIVE_INTERVAL`];
/// * `initial_rtt`, which is the client's own `server.initial_rtt_ms`. Each end times the packets
///   it sends, so the server's value does nothing for a client's first flight.
///
/// The unidirectional allowance stays [`MAX_PEER_UNI_STREAMS`], which covers the three streams a
/// server opens.
///
/// With `fec` the packets are smaller by the trailer the layer adds ([`client_limits`]).
pub(super) fn client_transport_config(
    initial_rtt: std::time::Duration,
    fec: bool,
) -> Result<quicapi::TransportConfig> {
    let mut transport = transport_config(&client_limits(fec))?;
    transport.initial_rtt(initial_rtt);
    transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
    transport.receive_window(CLIENT_CONNECTION_RECEIVE_WINDOW);
    transport.stream_receive_window(CLIENT_STREAM_RECEIVE_WINDOW);
    transport.max_idle_timeout(Some(
        IdleTimeout::try_from(CLIENT_IDLE_TIMEOUT).context("the client idle timeout")?,
    ));
    transport.keep_alive_interval(Some(CLIENT_KEEP_ALIVE_INTERVAL));
    Ok(transport)
}

/// The limits the client's transport is built from: the server's defaults, except that with `fec`
/// the initial MTU and the search's upper bound are lower by the trailer of the layer
/// (`fec::TRAILER_LEN`), so that a protected datagram is no larger than the one it replaces. The
/// initial MTU stays at least the 1200 bytes QUIC requires (RFC 9000 §14). The server's packets
/// are capped at the same upper bound by the client's `max_udp_payload_size`
/// (`super::client::client_endpoint`).
pub(super) fn client_limits(fec: bool) -> crate::config::Limits {
    let mut limits = crate::config::Limits::default();
    if fec {
        let less = u16::try_from(super::fec::TRAILER_LEN).expect("the trailer is a few bytes");
        limits.mtu_upper_bound = Some(limits.mtu_upper_bound() - less);
        limits.initial_mtu = limits
            .initial_mtu
            .saturating_sub(less)
            .max(crate::config::MIN_INITIAL_MTU);
    }
    limits
}

/// The per-stream receive window of a client, in bytes: the download ceiling of one tunnel.
///
/// quinn does not grow a window by itself, so one tunnel receives at most one window per round
/// trip. The window therefore has to cover the bytes in flight on the fastest line. At 200 Mbit/s
/// and a round trip of 110 ms, one round trip holds 2.75 MB. The server's controller may hold twice
/// that in flight, 5.5 MB. 16 MiB is about three times that.
const CLIENT_STREAM_RECEIVE_WINDOW: VarInt = VarInt::from_u32(16 * 1024 * 1024);

/// The connection receive window of a client, in bytes.
///
/// Four tunnels at their full [`CLIENT_STREAM_RECEIVE_WINDOW`]. The client is the only user of its
/// connection, so this bounds what one server can make the client hold, and nothing else.
const CLIENT_CONNECTION_RECEIVE_WINDOW: VarInt = VarInt::from_u32(64 * 1024 * 1024);

/// How often a client sends a keep-alive.
///
/// Half the server's default of 20 s. A client behind a NAT or a relay made the UDP mapping, and
/// its own keep-alive is what refreshes it. Three intervals fit in [`CLIENT_IDLE_TIMEOUT`], so the
/// interval is below half the idle timeout, as the server's pairing is: one lost keep-alive does
/// not end the connection.
const CLIENT_KEEP_ALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// The idle timeout a client advertises, and the bound of its HTTP/3 waits.
///
/// The value Surge advertises; the server's default is 60 s, and the shorter of the two is the one
/// in force (RFC 9000 §10.1). Three keep-alives fit in it.
pub(crate) const CLIENT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const _: () = assert!(
    CLIENT_STREAM_RECEIVE_WINDOW.into_inner() <= CLIENT_CONNECTION_RECEIVE_WINDOW.into_inner()
);
const _: () = assert!(CLIENT_KEEP_ALIVE_INTERVAL.as_secs() * 2 < CLIENT_IDLE_TIMEOUT.as_secs());

/// The bidirectional stream allowance a connection is accepted with.
///
/// A `min` rather than a flat constant, so that an operator who configures fewer than
/// [`INITIAL_BIDI_STREAMS`] gets what they configured and not more, before authentication as well
/// as after it. Nothing here can raise the configured value; the clamp only ever lowers it.
fn initial_bidi_streams(limits: &crate::config::Limits) -> u32 {
    limits.max_streams_bidi.min(INITIAL_BIDI_STREAMS)
}

/// Grants a connection the configured bidirectional stream allowance and the full connection
/// receive window.
///
/// The other half of [`INITIAL_BIDI_STREAMS`] and of [`INITIAL_CONNECTION_RECEIVE_WINDOW`], called
/// once per connection by [`crate::tunnel::Context::mark_authenticated`], the one place both ways
/// of authenticating reach. It lives here rather than there so that the two values each of these
/// can take are stated in the same file as each other, next to the reasoning that pairs them.
///
/// quinn spells the two directions differently (`max_concurrent_bidi_streams` on `TransportConfig`,
/// `set_max_concurrent_bi_streams` on `Connection`), and they are the same parameter. Raising it
/// allocates the new stream slots and queues a MAX_STREAMS frame. Raising the window adds the
/// difference to the connection's credit and queues a MAX_DATA frame. Both calls wake the
/// connection, so both frames leave on its next packet, no later than the one carrying the response
/// to the request that just authenticated.
pub(crate) fn admit_configured_streams(quic: &quicapi::Connection, max_streams_bidi: u32) {
    quic.set_max_concurrent_bi_streams(VarInt::from_u32(max_streams_bidi));
    quic.set_receive_window(CONNECTION_RECEIVE_WINDOW);
}

/// Whether a request on a connection has passed the credentials check, shared by everything that
/// asks.
///
/// One cell with three states and two transitions. Its readers are in three modules: the accept
/// loop's eviction candidacy (D80), the bound on how long a connection may say nothing (D76), and
/// the stream allowance above (D98). A request opens the gate with [`AuthGate::mark`], and the
/// accept loop claims it for eviction with `AuthGate::evict`; both are a compare-and-swap from
/// `UNKNOWN`, so whichever wins is the only transition. That is the whole point: an eviction cannot
/// take a connection whose request has just authenticated, and a request cannot proceed on a
/// connection the accept loop has already taken.
///
/// The two transitions are deliberately not one `store`. `mark` reports which of the three outcomes
/// it got, because the unknown-to-authenticated edge is what raises the stream allowance and must
/// happen exactly once however many requests authenticate at the same moment; `evict` reports
/// whether it won, because only a winning eviction may remove the slot and notify the connection. A
/// newtype rather than the atomic it wraps, because that invariant cannot survive as a convention
/// across three modules: a plain `store` written anywhere in them compiles and silently skips the
/// raise or reopens an evicted connection.
///
/// The gate also holds the connection's share of [`UnauthenticatedTotal`], because the transition
/// to authenticated is the moment the share has to leave the total. `mark` releases it on that
/// transition, and the gate's last clone releases it when it is dropped, however the connection
/// ends.
#[derive(Clone, Debug, Default)]
pub(crate) struct AuthGate(Arc<Gate>);

/// The cell of an [`AuthGate`] and the connection's share of the total.
#[derive(Debug, Default)]
struct Gate {
    state: AtomicU8,
    share: Share,
}

/// Nothing has passed through this gate yet.
const UNKNOWN: u8 = 0;
/// A request passed the credentials check; the gate stays open for the connection's life.
const AUTHENTICATED: u8 = 1;
/// An eviction took the connection's slot; no request on it may proceed.
const EVICTED: u8 = 2;

/// What one pass through an [`AuthGate`] found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MarkOutcome {
    /// This call won the transition from unknown to authenticated, so it must raise the
    /// connection's stream allowance.
    First,
    /// The gate was already open; the request proceeds and grants nothing.
    Already,
    /// An eviction won the transition first; the request must not proceed.
    Evicted,
}

impl AuthGate {
    /// A gate nothing has passed yet, whose share counts in a total of its own.
    #[cfg(test)]
    pub(crate) fn closed() -> Self {
        Self::default()
    }

    /// A gate nothing has passed yet, whose share counts in `total`.
    pub(super) fn counted_in(total: &UnauthenticatedTotal) -> Self {
        Self(Arc::new(Gate {
            state: AtomicU8::new(UNKNOWN),
            share: Share {
                total: total.clone(),
                counted: AtomicU64::new(0),
            },
        }))
    }

    /// Adds `more` received bytes to the connection's share of the total and returns the total,
    /// or `None` once a request has authenticated, which counts nothing.
    ///
    /// The gate is read again after the add. A `mark` that opened the gate before that read is seen
    /// here, and the share is released here. A `mark` after it releases what this call added,
    /// because its release follows its own compare-and-swap. Every operation is `SeqCst`, so the
    /// two orders are the only ones.
    pub(super) fn count(&self, more: u64) -> Option<u64> {
        if self.is_open() {
            return None;
        }
        let total = self.0.share.add(more);
        if self.is_open() {
            self.0.share.release();
            return None;
        }
        Some(total)
    }

    /// Records that a request passed the credentials check.
    ///
    /// `First` if this call won the transition and so must raise the stream allowance, `Already` if
    /// it was open, `Evicted` if the accept loop had already taken the slot. A compare-and-swap
    /// names exactly one winner however many race. `SeqCst` because the release of the share that
    /// follows a win is ordered against [`AuthGate::count`], which reads this cell around its add.
    pub(crate) fn mark(&self) -> MarkOutcome {
        match self.0.state.compare_exchange(
            UNKNOWN,
            AUTHENTICATED,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => {
                self.0.share.release();
                MarkOutcome::First
            }
            Err(AUTHENTICATED) => MarkOutcome::Already,
            // The failure value is the cell as it stood, and the two states a compare-and-swap from
            // `UNKNOWN` can lose to are authenticated and evicted. Only the latter reaches this
            // arm.
            Err(_) => MarkOutcome::Evicted,
        }
    }

    /// Claims the connection for eviction, `true` if this call won.
    ///
    /// Only the accept loop's eviction calls this, through
    /// [`crate::quic::roster`]: a slot whose request authenticated first cannot
    /// be taken, and the caller must leave it on the roster rather than notify
    /// a connection that is going to stay.
    pub(super) fn evict(&self) -> bool {
        self.0
            .state
            .compare_exchange(UNKNOWN, EVICTED, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Whether a request has passed the credentials check.
    ///
    /// True only for the authenticated state: a gate an eviction took answers false, so the
    /// connection stays under every pre-authentication bound for the moment it has left.
    pub(crate) fn is_open(&self) -> bool {
        self.0.state.load(Ordering::SeqCst) == AUTHENTICATED
    }
}

/// The bytes the receive check last read on every live connection of one endpoint that has not
/// authenticated, summed; see [`UNAUTHENTICATED_RECEIVE_TOTAL`].
///
/// Each connection adds to it through its [`AuthGate`], and only what it added is ever taken off,
/// so the sum never goes below zero and holds nothing of a connection that has ended.
#[derive(Clone, Debug, Default)]
pub(crate) struct UnauthenticatedTotal(Arc<AtomicU64>);

/// One connection's part of an [`UnauthenticatedTotal`].
///
/// The total is raised before `counted` and `counted` is taken before the total is lowered, so at
/// every moment the total is at least the sum of every share's `counted`, and a release cannot
/// take it below zero.
#[derive(Debug, Default)]
struct Share {
    total: UnauthenticatedTotal,
    counted: AtomicU64,
}

impl Share {
    /// Adds `more` and returns the total just after.
    fn add(&self, more: u64) -> u64 {
        let total = self.total.0.fetch_add(more, Ordering::SeqCst) + more;
        self.counted.fetch_add(more, Ordering::SeqCst);
        total
    }

    /// Takes everything this share added off the total. A second call takes nothing.
    fn release(&self) {
        let counted = self.counted.swap(0, Ordering::SeqCst);
        self.total.0.fetch_sub(counted, Ordering::SeqCst);
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.release();
    }
}

/// The quinn congestion controller factory named by `[limits] congestion_control`.
///
/// `TransportConfig` has no getter for the factory and its `Debug` skips it, so the mapping is
/// invisible to the assertions on [`transport_config`]: a `Bbr => CubicConfig` slip passes every
/// one of them. The failure it would cause is not subtle in production (the download direction of a
/// long international path falls to near zero), but it is silent there, so the unit tests open a
/// connection with the transport parameters and downcast the controller it runs.
///
/// `bbr` builds volto's own controller of [`crate::congestion`] (D108).
fn congestion_factory(
    cc: CongestionControl,
) -> Arc<dyn quicapi::congestion::ControllerFactory + Send + Sync> {
    match cc {
        CongestionControl::Bbr => Arc::new(crate::congestion::BbrConfig),
        CongestionControl::Cubic => Arc::new(quicapi::congestion::CubicConfig::default()),
        CongestionControl::NewReno => Arc::new(quicapi::congestion::NewRenoConfig::default()),
    }
}

/// Aggregate flow-control window for one authenticated connection, in bytes.
///
/// quinn's own default is `VarInt::MAX`, no aggregate limit at all. After authentication the stream
/// limit is `max_streams_bidi`, 1024 by default, so without this cap the per-stream product would
/// grow with it to gigabytes of receive buffer on one connection. A connection is accepted on
/// [`INITIAL_CONNECTION_RECEIVE_WINDOW`] and given this value by its first authenticated request
/// (`admit_configured_streams`), so what a peer that has proved nothing can make this process hold
/// is bounded before that request ([`UNAUTHENTICATED_RECEIVE_BUDGET`]), not here.
///
/// The cap only constrains data that has arrived and not yet been read, and both tunnel pumps read
/// continuously, so it binds exactly when the target is slower than the client, which is the case
/// that should be bounded.
///
/// Read means taken from quinn. A tunnel's reader takes up to [`crate::h3api::READ_AHEAD_CHUNKS`]
/// chunks per read, and those count as read while they wait to be relayed, so each established
/// tunnel can hold one read's worth beyond this cap. A request stream is read one chunk at a time
/// until its request has been accepted, so the read-ahead adds nothing to what an unauthenticated
/// peer can make the process hold.
///
/// 16 MiB against the 2 MiB per-stream window: eight simultaneously saturated tunnels still get
/// their full stream windows, while the worst case stops being a function of `max_streams_bidi`.
pub const CONNECTION_RECEIVE_WINDOW: VarInt = VarInt::from_u32(16 * 1024 * 1024);

/// Aggregate flow-control window a connection is accepted with, in bytes, until a request on it
/// authenticates (D99).
///
/// What it bounds. quinn counts against this window the highest offset received on each stream,
/// minus what has been read, so bytes past a withheld byte count in full and cannot be read until
/// the gap is filled. Before authentication a connection has 16 bidirectional streams
/// ([`INITIAL_BIDI_STREAMS`], D98) and 16 unidirectional ones ([`MAX_PEER_UNI_STREAMS`]) of the 2
/// MiB [`STREAM_RECEIVE_WINDOW`], 64 MiB of per-stream credit, so this window is what binds. It
/// bounds stream data and not the memory that data keeps: a piece quinn holds keeps alive the
/// datagram it arrived in, whatever else that datagram carried. That memory is bounded by
/// [`UNAUTHENTICATED_RECEIVE_BUDGET`]. DATAGRAM frames do not count against this window, and
/// neither do CRYPTO frames: quinn holds those in their own buffers, the two pinned below.
///
/// Why it cannot hold up a client. The HTTP/3 layer reads every byte a request needs before it is
/// judged as it arrives: the control stream, the QPACK stream types, and each request's HEADERS,
/// which are cut at `h3api::MAX_FIELD_SECTION_SIZE` (64 KiB) per frame and at the 1 MiB HEADERS
/// budget across streams, an overshoot being stopped and so returning its credit. Reading returns
/// credit, so those bytes take room in this window only while they are in transit. The bytes that
/// wait unread are those a client sends after a complete HEADERS and before the tunnel relays, an
/// optimistic upload or capsules before the 200, or a TCP tunnel's first bytes behind a 200 sent
/// before the target connects (D135), and that complete HEADERS is all the first request needs to
/// authenticate. So the largest request accepted before authentication is one 64 KiB field section,
/// and it fits beside a full 64 KiB SETTINGS frame with most of the window to spare even if nothing
/// were read. Data past it is held to 1 MiB until the raise, which goes out before the request's
/// name is resolved.
///
/// Lowering an `initial_max_data` the peer may remember is safe because this server never accepts
/// 0-RTT, which is the only case RFC 9000 §7.4.1 forbids it in: "If 0-RTT data is accepted by the
/// server, the server MUST NOT reduce any limits or alter any values that might be violated by the
/// client with its 0-RTT data."
pub const INITIAL_CONNECTION_RECEIVE_WINDOW: VarInt = VarInt::from_u32(1024 * 1024);

/// Bytes of UDP datagrams a connection may receive before a request on it authenticates.
///
/// What quinn keeps for a connection is a slice of a datagram routed to it, each datagram in an
/// allocation of its own (`unbatch`). quinn counts every datagram it routes to a connection, whole,
/// in the connection's received bytes: one it cannot decrypt, one whose data it holds already, and
/// the packets coalesced behind the first. Its flow control counts stream data by offset and not
/// the datagrams the data keeps alive, so this count, not a receive window, bounds what a peer that
/// has proved nothing can make the process hold. A connection past it is closed from its accept
/// until its first request passes the credentials check (`server::over_budget`); an authenticated
/// connection is never counted. A connection can pass it by what arrives in one interval of the
/// check. What all such connections may receive together is [`UNAUTHENTICATED_RECEIVE_TOTAL`].
///
/// What one connection can make the process hold is the datagrams it received and quinn's
/// bookkeeping for the pieces of stream and CRYPTO data it holds, which this count does not see.
/// quinn keeps at most 2048 pieces in one reassembly buffer before it merges them, and a connection
/// has at most 35 such buffers before it authenticates: one per stream it may open
/// ([`INITIAL_BIDI_STREAMS`], [`MAX_PEER_UNI_STREAMS`]) and one for the CRYPTO frames of each
/// packet number space, which quinn keeps after it discards the space's keys. A piece costs 96
/// bytes beyond its datagram, a 56-byte heap entry and the 40-byte shared header of its `Bytes`, so
/// the bookkeeping is at most about 7 MB. With its datagrams, a connection at this budget holds at
/// most about 11.5 MB. A connection whose peer has sent 1-RTT packets also holds about 0.19 MB that
/// does not grow with what it receives. Measured on quinn-proto 0.11.19 (D151).
///
/// A client sends less before its first request authenticates: its handshake flights, a few KB; a
/// SETTINGS frame of at most 64 KiB; the HEADERS of its first requests, within the 1 MiB budget;
/// stream data within [`INITIAL_CONNECTION_RECEIVE_WINDOW`], 1 MiB; and HTTP Datagrams within
/// `DATAGRAM_RECEIVE_BUFFER`, 1.25 MB. That is about 3.4 MB, and 4 MiB leaves a fifth on top for
/// packet headers, AEAD tags and retransmissions. A client authenticates one round trip after its
/// handshake, when its congestion window has let it send a small part of that.
pub const UNAUTHENTICATED_RECEIVE_BUDGET: u64 = 4 * 1024 * 1024;

/// Bytes of UDP datagrams that the connections of one endpoint which have not authenticated may
/// have received together before those past [`UNAUTHENTICATED_RECEIVE_FLOOR`] are closed.
///
/// The sum is of what the receive check last read on each such connection (`server::over_budget`).
/// A connection's share leaves it when a request on the connection authenticates and when the
/// connection ends, whichever way it ends, because its `AuthGate` takes the share off on both.
/// While the sum is at or under this total, each connection has its
/// [`UNAUTHENTICATED_RECEIVE_BUDGET`]. While the sum is over it, a connection that has not
/// authenticated and has received more than the floor is closed at its next check, the close the
/// budget makes.
///
/// So the sum is at most the larger of this total and `max_connections` times the floor, plus what
/// arrives within one interval of the check. At the default `max_connections` of 256 both terms are
/// 16 MiB. With `max_connections` = 0, which sets no cap, the second term grows with the number of
/// connections.
///
/// A counted byte makes the process hold at most about 4.1 bytes of heap, 4.4 bytes in allocator
/// blocks: that is a piece of one byte in the smallest datagram that leaves a piece held, 31 bytes.
/// So 16 MiB of counted bytes holds at most about 69 MB, 74 MB in allocator blocks, and each
/// connection adds the 0.19 MB that does not grow. Measured on quinn-proto 0.11.19 with the macOS
/// allocator and with mimalloc (D151).
pub const UNAUTHENTICATED_RECEIVE_TOTAL: u64 = 16 * 1024 * 1024;

/// Bytes a connection that has not authenticated may receive whatever the other such connections
/// have received; see [`UNAUTHENTICATED_RECEIVE_TOTAL`].
///
/// A client of ours is far under it when its first request authenticates. Measured at the server at
/// that moment: 3955 bytes in 4 datagrams from `bauta`, and 3940 bytes in 5 datagrams from the test
/// client on rustls that offers ECH with X25519MLKEM768 first. A client sends its first request in
/// its first flight after the handshake, which its initial congestion window limits; RFC 9002 §7.2
/// recommends ten datagrams, about 14 KB. So the floor does not reach a client whose first request
/// authenticates, also while the total is exceeded.
pub const UNAUTHENTICATED_RECEIVE_FLOOR: u64 = 64 * 1024;

const _: () = assert!(UNAUTHENTICATED_RECEIVE_FLOOR < UNAUTHENTICATED_RECEIVE_BUDGET);
const _: () = assert!(UNAUTHENTICATED_RECEIVE_BUDGET < UNAUTHENTICATED_RECEIVE_TOTAL);

/// Per-stream flow-control window, in bytes.
///
/// A deliberate raise above quinn's own default of 1,250,000, not inherited from it and not a pin
/// at it. No RFC constrains the value. RFC 9000 §4.2 leaves the amount of credit to implementations
/// outright, and §4.3 only observes the consequence of getting it wrong: an endpoint that "cannot
/// ensure that its peer always has available flow control credit that is greater than the peer's
/// bandwidth-delay product" finds "its receive throughput will be limited by flow control". That is
/// advice, not a requirement, and it is the whole of the case. The production path's BDP (a 100
/// Mbps client uplink over a 95 ms RTT) is about 1.19 MB, so quinn's default is roughly 1.05x it:
/// exactly one BDP, with no margin for a window update still in flight. 2 MiB is about 1.75x. Surge
/// sizes its own side far higher: its ClientHello advertises `initial_max_stream_data_bidi_local` =
/// 12 MiB per stream.
///
/// Not a memory decision. [`CONNECTION_RECEIVE_WINDOW`] is the real bound: the invariant is that
/// (the sum of the highest offsets received) minus (the bytes read) stays within it. So a larger
/// per-stream window cannot raise the per-connection worst case, which is 16 MiB. What this value
/// actually decides is how few simultaneously saturated tunnels it takes to spend the whole
/// connection's credit (16 MiB / 2 MiB = 8). That is a fairness property rather than a memory one,
/// and 8:1 is still far more conservative than the 1.33:1 the peer itself runs (16 MiB of
/// `initial_max_data` against 12 MiB per stream). The per-tunnel ceiling in the download direction
/// is whatever the client advertises to us and is not settable here.
pub const STREAM_RECEIVE_WINDOW: VarInt = VarInt::from_u32(2 * 1024 * 1024);

/// quinn's own default per-stream receive window, in bytes.
///
/// Not a value this server uses, [`STREAM_RECEIVE_WINDOW`] is what reaches the wire, but the number
/// the reasoning there is written against, so it is stated once and checked by
/// `quinn_has_not_moved_the_defaults_we_quote` rather than left as a claim in prose that a
/// dependency bump could quietly falsify.
#[cfg(test)]
const QUINN_DEFAULT_STREAM_RECEIVE_WINDOW: u64 = 1_250_000;

/// Aggregate outbound stream data retained per connection, in bytes.
///
/// The mirror image of [`CONNECTION_RECEIVE_WINDOW`], and the only bound on what this process
/// buffers for a client that has stopped reading. quinn-proto 0.11.x counts bytes retained from
/// application writes rather than bytes still unacknowledged: acknowledged data goes on counting
/// until the storage holding it is released, which is what makes this a bound on memory rather than
/// only on data in flight. What it counts is bytes accepted from the buffers this process hands
/// over, so a slice of a larger allocation can retain more than the limit accounts for. That is the
/// amplification the 64 KiB relay block in `tunnel/tcp/relay.rs` is shaped to hold at 1.33x for
/// reads of 16 KiB or more, and within the bounds by read size listed on `RELAY_BLOCK_SIZE` below
/// that; see D47.
///
/// Set to exactly what quinn already defaults to, so it changes nothing on the wire. Pinned rather
/// than inherited: quinn derives the default from a private constant, and the arithmetic above is
/// quoted against it.
///
/// Note the asymmetry it leaves: 16 MiB of inbound credit granted against a 10 MB outbound cap, on
/// a proxy whose traffic is mostly outbound. That is an accepted decision, not an oversight.
/// Lifting the outbound cap to match would add roughly 1.6 GiB of theoretical worst case across
/// `max_connections` (256 by default) in exchange for throughput we cannot measure a need for.
///
/// This is the window relay data gets, and all of it. While an answer to a request is being
/// written, the HTTP/3 layer raises the connection's window by [`crate::h3api::ANSWER_ROOM`] and
/// holds relays, so the answer does not wait for bulk downloads to free this window (D136). The
/// bound on what one connection holds unacknowledged is therefore this value plus that room while
/// an answer is being written, and this value otherwise.
pub const SEND_WINDOW: u64 = 10_000_000;

/// How long after a black-hole detection the next MTU search starts.
///
/// quinn's detector puts a connection back to 1200-byte packets when it holds four loss bursts of
/// larger ones, and searches upward again after this long (quinn-proto 0.11.19
/// `src/connection/mtud.rs`, `on_black_hole_detected`). Its default is 60 s. The detector also
/// fires on loss that has nothing to do with size (D122), and while a connection sits at 1200 a
/// CONNECT-UDP session on it loses every target packet too large for a datagram of that size, which
/// stalls a QUIC flow inside the session until the search has run.
///
/// Ten seconds bounds that stall. The value is not free on a path that delivers single probes at a
/// size it cannot carry under load: there the search succeeds, the data is lost again, and each
/// round costs a window of packets, so a shorter value loses more of them (D122, addendum of
/// 2026-11-28). On a path that drops probes too, the value changes nothing but the time of the one
/// search that follows the detection.
pub const BLACK_HOLE_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(10);

// D47's invariants and its validation rules, as arithmetic. The rules hold between the values
// whether or not these three ever become configuration keys: the stream window is at least 64 KiB,
// at most an eighth of the connection window, and below 4 MiB, where the fairness crossover falls
// to four saturated tunnels and which that ADR says is not to be tried; the send window is never
// below the stream window it feeds.
const _: () = assert!(STREAM_RECEIVE_WINDOW.into_inner() >= 64 * 1024);
const _: () =
    assert!(STREAM_RECEIVE_WINDOW.into_inner() <= CONNECTION_RECEIVE_WINDOW.into_inner() / 8);
const _: () = assert!(STREAM_RECEIVE_WINDOW.into_inner() < 4 * 1024 * 1024);
const _: () = assert!(SEND_WINDOW >= STREAM_RECEIVE_WINDOW.into_inner());

// The initial window only ever lowers, and it leaves room for one request's largest field section
// and a SETTINGS frame of the same cap with nothing read.
const _: () = assert!(
    INITIAL_CONNECTION_RECEIVE_WINDOW.into_inner() <= CONNECTION_RECEIVE_WINDOW.into_inner()
);
const _: () = assert!(
    INITIAL_CONNECTION_RECEIVE_WINDOW.into_inner() >= 2 * crate::h3api::MAX_FIELD_SECTION_SIZE
);

/// Inbound QUIC DATAGRAM bytes the transport buffers per connection.
///
/// Exactly what quinn already defaults to, pinned for the reason given on [`SEND_WINDOW`]. Here a
/// moved default would also change what an unauthenticated peer can make this process hold.
///
/// It is 1.25 MB per connection, 320 MB across the default `max_connections`, and every byte of it
/// is reachable before a credential has been seen: quinn buffers whatever the peer sends,
/// `route_datagrams` drains the queue, and before authentication every datagram in it is routed to
/// the `Unroutable` drop because the session table is empty, apart from the few the connection
/// holds for a session about to claim them (`h3::router::EARLY_DATAGRAMS`, about 11.5 KiB). It is
/// larger than the 1 MiB [`INITIAL_CONNECTION_RECEIVE_WINDOW`] beside it, and is still pinned
/// rather than lowered: the HTTP/3 router drains it as it fills, so it holds what arrived since the
/// last drain, and the same buffer carries an authenticated connection's CONNECT-UDP traffic.
///
/// Not `None`, which would disable inbound datagrams altogether and with them CONNECT-UDP, and not
/// a `[limits]` key, for D47's reason: three coupled numbers that operations can diagnose neither
/// failure mode of.
const DATAGRAM_RECEIVE_BUFFER: usize = 1_250_000;

/// Out-of-order CRYPTO frame bytes the transport buffers per connection.
///
/// Pinned at quinn's own 16 KiB, on the same argument as
/// [`DATAGRAM_RECEIVE_BUFFER`]: a peer that has authenticated nothing can fill
/// it. 16 KiB is ample for the one client flight this server
/// ever reassembles, a ClientHello, which is 1.2 KB and up with a
/// post-quantum key share.
const CRYPTO_BUFFER_SIZE: usize = 16 * 1024;

/// How many packet numbers behind the largest acknowledged one a packet must be for quinn to
/// declare it lost by count: never, so only [`LOSS_TIME_THRESHOLD`], in `src/congestion/mod.rs`,
/// declares a loss.
///
/// quinn's default is 3, the value RFC 9002 section 6.1.1 recommends as the initial one. The same
/// section goes on: "Some networks may exhibit higher degrees of packet reordering, causing a
/// sender to detect spurious losses." A sender at 14 000 packets a second puts 70 packets on the
/// wire in 5 ms, so with a threshold of 3 every packet that a path delivers 5 ms late is declared
/// lost. It is sent again although it arrived, and the congestion controller is told of a loss that
/// did not happen.
///
/// D116 has the measurement: on a production path that reorders, quinn's defaults declared most of
/// the late packets lost, and these two constants declared 13 to 28 percent of them lost with no
/// change in real loss.
///
/// The count is switched off rather than raised because a count is a time that depends on the
/// sending rate: 1000 packets are 70 ms at 14 000 packets a second and 7 ms at ten times that.
/// RACK-TLP makes the same choice for TCP once a connection has seen reordering (RFC 8985 section
/// 6.2, step 4): "Otherwise, if some reordering has been observed, then RACK does not trigger fast
/// recovery based on DupThresh." quinn 0.11 cannot observe reordering per connection, so the choice
/// is made for every connection. On a path that does not reorder, the cost is the time
/// [`LOSS_TIME_THRESHOLD`] waits before a packet that really was lost is sent again.
///
/// Not a `[limits]` key: there is one value that is right for a path that reorders, and what it
/// costs a path that does not is a quarter of a round trip on a real loss, which no operator can
/// read off a log to tune against.
const LOSS_PACKET_THRESHOLD: u32 = u32::MAX;

/// Unidirectional streams a peer may have open on one connection at a time.
///
/// HTTP/3 gives a client exactly three of them, the control stream and the QPACK encoder/decoder
/// pair (RFC 9114 §6.2, RFC 9204 §4.2), and Surge opens those three and nothing else. Everything
/// past them is either an unknown type, which RFC 9114 §6.2 has this server abort rather than
/// reject, or a second stream of a kind that may only be opened once, which is a connection error.
/// So no client that behaves needs a fourth, and a peer that opens them anyway costs a task each
/// while it says nothing.
///
/// Sixteen rather than three: this is a transport parameter, so exceeding it is a QUIC-level
/// failure with no application-level explanation attached, and the margin means an ordinary client
/// can only meet it by doing something the HTTP/3 layer would refuse anyway. quinn's own default
/// is 100.
pub const MAX_PEER_UNI_STREAMS: u32 = 16;

/// Bidirectional streams a peer may have open before it has authenticated.
///
/// `[limits] max_streams_bidi` is what an authenticated connection is worth: one stream per tunnel,
/// 1024 of them by default. Advertised at the handshake, it would be handed to every peer that
/// could complete one. A client that had proved nothing could then open 1024 request streams at
/// once and draw a 407 on each: 1024 parked request tasks and 1024 refusals written for a peer with
/// no credentials. Neither of the other pre-authentication bounds is a bound on *concurrency*:
/// D77's 1 MiB HEADERS budget bounds bytes buffered, and D76's absolute deadline bounds time.
///
/// It would also be work this process pays for at the wrong moment. quinn reserves a stream slot
/// for every unit of the allowance when the connection is *created*, not when a stream is opened
/// (see `docs/configuration.md`), so the configured value would be a per-handshake cost that a peer
/// never had to authenticate to impose. Clamping moves it to the first request that passes the
/// credentials check.
///
/// Sixteen, the same number as [`MAX_PEER_UNI_STREAMS`] and for the same kind of reason: margin
/// over what the protocol needs rather than the minimum, because running into a transport parameter
/// is a QUIC-level stall with no application-level explanation attached. It happens to be exactly
/// D77's budget as well: sixteen field sections at the 64 KiB per-frame cap is the 1 MiB a
/// connection may buffer. So what an unauthenticated peer can hold in HEADERS is bounded twice by
/// the same number.
///
/// # Why it cannot stall a client that bursts
///
/// A seventeenth CONNECT sent before the first answer is blocked (STREAMS_BLOCKED, backpressure
/// rather than an error) until the first request authenticates. That raise is made before any name
/// is resolved, so its MAX_STREAMS goes out on the packet carrying the first response, and the
/// seventeenth tunnel waits only the round trip the client was already waiting (D98,
/// `docs/configuration.md`).
///
/// Closing streams returns credit before authentication too. RFC 9000 §4.6 leaves that to the
/// receiver ("this document leaves implementations to decide when and how many streams should be
/// advertised to a peer via MAX_STREAMS. Implementations might choose to increase limits as streams
/// are closed"), and quinn announces one only once an eighth of the window has come back, so three
/// closes rather than one. That is why the raise is what a burst waits on and not the churn.
///
/// Which is also why the raise is not conditioned on hearing from the peer. The same section: "An
/// endpoint MUST NOT wait to receive this signal before advertising additional credit, since doing
/// so will mean that the peer will be blocked for at least an entire round trip, and potentially
/// indefinitely if the peer chooses not to send STREAMS_BLOCKED frames."
pub const INITIAL_BIDI_STREAMS: u32 = 16;

#[cfg(test)]
mod tests;
