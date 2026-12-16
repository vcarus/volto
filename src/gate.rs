//! The SNI gate: which handshakes are allowed to reach quinn at all.
//!
//! A UDP port that answers anything is a port a scan finds. quinn's endpoint is conservative but
//! not silent: a long-header packet naming a version it does not speak draws a Version Negotiation
//! packet, an Initial whose Destination Connection ID is shorter than the eight bytes RFC 9000 §7.2
//! requires draws a CONNECTION_CLOSE, and a short-header packet for no live connection can draw a
//! Stateless Reset. Each of those is a correct answer to a QUIC peer and an answer to a scanner as
//! well. The third is not this module's: the endpoint is built with a connection ID generator that
//! makes quinn drop such a packet instead (`quic::cid`), with the gate on or off.
//!
//! This module puts a filter *under* quinn, at the socket, so that a datagram quinn would answer
//! never reaches it. It is off unless `[security] expected_sni` names at least one host or
//! `[server] ech_key` names an ECH key: with neither, which is the shipped default, every datagram
//! passes through untouched until the drain begins (`Expected::close`). Without a key the gate
//! keeps no state and judges each datagram on its own, as the next four sections describe. A key
//! adds the hold of the section after them.
//!
//! # What passes
//!
//! With the gate open, a received datagram is judged by its first QUIC packet. One packet is enough
//! to judge the whole datagram because RFC 9000 §12.2 says "Receivers MAY route based on the
//! information in the first packet contained in a UDP datagram" and, in the same paragraph,
//! "Senders MUST NOT coalesce QUIC packets with different connection IDs into a single UDP
//! datagram":
//!
//! * **Short header**: passes. It belongs to a connection this endpoint may already hold, and the
//!   gate keeps no connection state to judge it with; see *Short headers* below.
//! * **Long header, version not 1**: refused, whatever the version is. What that removes depends on
//!   the version. quinn's default `EndpointConfig`, which [`crate::quic::Server::bind`] takes with
//!   only its connection ID generator replaced (`quic::cid`), supports seven: version 1 and the six
//!   draft numbers `0xff00001d` to `0xff000022` (quinn-proto 0.11.x `src/lib.rs`,
//!   `DEFAULT_SUPPORTED_VERSIONS`). For a version outside that list quinn would send a Version
//!   Negotiation packet in reply to a datagram of 1200 bytes or more, and refusing removes the
//!   reply. For one of the six drafts quinn would open a connection, and refusing removes the
//!   service. Nothing this server interoperates with is affected, because Surge speaks version 1.
//! * **Long header, not an Initial**: passes. quinn drops a Handshake or 0-RTT packet for an
//!   unknown connection without a word.
//! * **An Initial in a datagram below 1200 bytes**: passes, because RFC 9000 §14.1 has the server
//!   discard it and quinn does exactly that, silently.
//! * **An Initial whose Destination Connection ID is shorter than eight bytes**: refused, on the
//!   header alone and whether or not the packet authenticates. Nothing legitimate is this shape
//!   (RFC 9000 §7.2, quoted at `MIN_CLIENT_CONNECTION_ID`), and quinn answers it with the
//!   CONNECTION_CLOSE named above before it reads a frame.
//! * **An Initial this server cannot open**: passes. Only a client's *first* Initial packets are
//!   keyed by their own Destination Connection ID: once the server has answered, the client
//!   addresses it by the connection ID the server chose (RFC 9000 §7.2) while the Initial keys stay
//!   the ones derived from the first packet (RFC 9001 §5.2), so the acknowledgements and later
//!   fragments of a handshake already admitted here cannot be opened without its state. They belong
//!   to a flight that was judged when it started; a forgery that is not one of them fails quinn's
//!   own decryption and is dropped there without a reply.
//! * **An Initial whose frames do not parse, or carry a type no Initial packet may carry** (RFC
//!   9000 §17.2.2): refused. quinn closes the connection over it with a CONNECTION_CLOSE, and no
//!   client sends it.
//! * **An Initial whose CRYPTO frames carry different bytes at one offset, or reach past the 16 KiB
//!   libssl reads at the Initial level**: refused, as the hold refuses them. Its frames are joined
//!   by the reassembly the hold uses, so the two read one packet alike.
//! * **An Initial with no CRYPTO frame at offset 0**: passes. It is an acknowledgement or a later
//!   fragment of a handshake already in progress, and the flight it belongs to was judged when it
//!   started. Without a key the gate reads the first packet of a datagram only (D115), so a first
//!   packet of PING and PADDING with a whole ClientHello in an Initial coalesced behind it passes
//!   too, and its name is judged by the second gate.
//! * **An Initial whose ClientHello is cut short before its extensions**: passes. A ClientHello may
//!   span several Initial packets, and a gate that guessed here would refuse a legitimate client
//!   whose first flight is large; the ClientHello callback in [`crate::tls`] is the second gate
//!   that catches what this one lets through.
//! * **An Initial carrying a complete ClientHello**: refused unless its `server_name` extension
//!   (RFC 6066 §3) names a host in the configured list.
//!
//! # How a datagram is refused
//!
//! Not by removing it from the batch. Each datagram is an entry of the receive call, and taking
//! one out would mean moving every later entry's bytes and metadata into its place. Instead the
//! refused datagram is left in place with its Destination Connection ID *length* byte overwritten
//! by a value no connection ID may have (RFC 9000 §17.2 caps it at 20 bytes), which quinn's
//! decoder rejects without a reply (`blind` says why).
//!
//! The obvious alternative, clearing the fixed bit, does not work here: quinn accepts either value
//! for it unless `EndpointConfig::grease_quic_bit` is turned off, and it defaults to on.
//!
//! # What is left uncovered
//!
//! An Initial the gate passes because it can read no name out of it still reaches quinn, and quinn
//! acknowledges it if anything in it is ack-eliciting: a PING and nothing else, a ClientHello cut
//! short before its extensions, a lone CRYPTO frame at a non-zero offset. Each draws an
//! acknowledgement with no name anywhere in it. The second and the third are the fail-open branch
//! above, and refusing them is refusing the large first flight this module deliberately lets
//! through; the first could be refused on its own, and doing so would leave the other two
//! answering, so it would change nothing about what somebody able to build an Initial packet can
//! learn here. All three cost that somebody a QUIC v1 Initial keyed the way RFC 9001 §5.2 says,
//! which is a probe aimed at this server rather than the scan of an address the gate is for.
//!
//! A ClientHello that reaches libssl past this gate (cut short and completed in the next datagram,
//! or in an Initial coalesced behind a first packet without one) and names a host off the list
//! draws more than an acknowledgement: the second gate refuses it with an `unrecognized_name(112)`
//! alert in a CONNECTION_CLOSE (D106).
//!
//! Nor is any of this traffic obfuscation. The gate hides that a *service* is here from somebody
//! who does not know the name to ask for; it does nothing about what a connection looks like once
//! one is open.
//!
//! # Short headers
//!
//! The gate passes every short-header packet. Telling a live connection's packets from a stranger's
//! needs the set of live connection IDs, which lives inside quinn, and filtering on the four-tuple
//! instead would break the connection migration a mobile client behind a relay's NAT depends on.
//!
//! # The hold, with an ECH key
//!
//! The server never publishes its ECHConfigList; an operator hands it to each client. So an ECH
//! extension that opens under the key is a credential, and it can be checked before the server
//! sends a single packet (D115). It cannot be checked from one Initial packet: the HPKE associated
//! data is the whole outer ClientHello (RFC 9849 §5.2, quoted at `EchKey::opens`), and a
//! ClientHello with a post-quantum key share does not fit one packet. So with a key configured the
//! gate keeps state.
//!
//! Every datagram is still judged by its first packet, and every rule of *What passes* that is
//! decided before the packet is opened stays as it is: a version other than 1 and a Destination
//! Connection ID under eight bytes are refused, and a short header, a long header that is not an
//! Initial, an Initial in a datagram under 1200 bytes and an Initial that does not open under its
//! own connection ID's keys pass. An Initial that does open is the first flight of a new handshake,
//! and it is *held*: copied out of the batch, under the key of its Destination Connection ID and
//! source address, together with the CRYPTO bytes its frames carry. Those are the bytes of the
//! first packet and of every Initial packet coalesced behind it that quinn reads too, because quinn
//! hands libssl the CRYPTO bytes of every Initial in the datagram (`initial::coalesced_frames` says
//! how far it reads). An Initial behind the first with another Destination Connection ID, which
//! quinn would read under the first packet's keys and no sender may build, drops the datagram and
//! its flight, and so does one that does not open, which quinn may open under a packet number it
//! expands differently. Every Initial the hold reads, the first packet of a datagram included, is
//! also held to what quinn checks before it reads a packet into the connection: the Source
//! Connection ID and the token of the flight's first packet, Reserved Bits clear, and a packet
//! number quinn accepts after the ones before it (`hold::read_alike` says where quinn checks each).
//! A packet that fails one of these drops the flight, because quinn would skip it or close the
//! connection over it, and the ClientHello the hold judged would not be the one libssl is handed.
//! The datagram in the batch is blinded, so quinn never sees it there. When the CRYPTO stream of a
//! flight holds a whole ClientHello, the flight is judged, and either every datagram it held is
//! released to quinn in the order they arrived, or all of them are dropped and nothing is sent. The
//! judgement is `judge::judge_flight`, whose rule table admits an ECH extension a configured key
//! opens unless it is a replay, drops one no configured key opens whatever `[security] require_ech`
//! says (our own rule, a deviation from RFC 9849 §7.1), and judges a ClientHello without ECH by
//! `require_ech` and by its name, against the whole ClientHello rather than one packet.
//!
//! During a key rotation the server holds two keys, the current one and the previous one
//! (`server.ech_previous_key`), with different config_ids. The key is picked by the config_id the
//! ECH extension names, and only that key tries to open it, so a flight costs at most one HPKE open
//! with either number of keys. An extension that names neither config_id is not opened at all, and
//! one the named key does not open is dropped as before.
//!
//! An Initial that carries no ClientHello (a PING, a lone CRYPTO frame past offset 0, a ClientHello
//! cut short) is held like any other and, when nothing completes it, dropped. So the
//! acknowledgements of *What is left uncovered* are not sent while a key is configured.
//!
//! **Bounds.** Everything held came from a peer that has not authenticated, so the hold is bounded
//! in time, in number and in bytes at once, each by a constant in `hold` with its reason
//! (`HOLD_LIFETIME`, `HOLD_FLIGHTS`, `HOLD_FLIGHT_BYTES`, `HOLD_HELLO_BYTES`, `HOLD_TOTAL_BYTES`).
//! A full table, or a hold out of bytes, evicts its oldest flight. No timer runs: a flight past its
//! lifetime is never released, and it is freed by the next first Initial that reaches the hold,
//! which is when its room could be wanted.
//!
//! **Release.** A released datagram has to come back in a later receive call, since the batch it
//! arrived in has already been handed over with it blinded. `poll_recv` therefore hands out
//! released datagrams first, one to a buffer with a stride of its own length, before it reads the
//! socket again, and with no waker of its own (`poll_recv` says why).
//!
//! **The replay record** keeps the `enc` of every flight a key opened, with its address, and does
//! not expire by time. It is bounded by count, in two maps that change places: it recognises a
//! copy of each of the last 2^19 flights it recorded, and of none older than the last 2^20, and
//! holds 34 MiB at its bound (`REPLAY_ENTRIES` says how). Only a flight a key opened adds to it, so
//! a peer without a key cannot grow it. No reload empties it, whatever it does to the keys
//! (`Expected::set` says why). It is not kept across a restart.
//!
//! **Limits.** Three are known and not handled. First, the replay record admits whichever copy of a
//! flight completes first. A copy that reaches the server from another address before the client's
//! own last packet is admitted, and the client's flight is then dropped as the replay. The two
//! cannot be told apart without a freshness field, which a first flight does not carry, and the
//! copy has to come from a position on the path that can get ahead of the original. Second, a
//! flight is keyed by its source address, so a client whose source port changes between two packets
//! of one first flight leaves two halves that never complete; the flight completes when the client
//! sends it again from the new port. A port change between an admitted flight and its
//! retransmission makes the retransmission look like a replay, and it is dropped until the client
//! makes a new attempt, which carries a new `enc`. These two end in silence rather than in an
//! error. Third, the hold forgets a flight when it releases it, so a later flight to the same
//! connection ID from the same address is judged on its own, and quinn, which keeps the CRYPTO
//! bytes it read first and takes only the offsets it lacks, can hand libssl a ClientHello made of
//! the start of one judged flight and the end of the other. It is left because the mixture takes
//! two fresh ClientHellos whose ECH opens under one connection ID, the outer ClientHello it makes
//! is neither of them, so its ECH does not open and the handshake is refused, and the TLS layer's
//! ClientHello callback judges it a second time.

use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use tracing::{debug, error};

use crate::logfmt::{Sampler, escaped_bytes};
pub use crate::names::Names;
use crate::quicapi::udp::{RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

mod hold;
mod initial;
mod judge;
mod policy;
mod replay;
mod seam;

#[doc(hidden)]
pub use hold::Dropped;
use hold::{Arrival, Memory};
pub(crate) use initial::{DCID_LENGTH_OFFSET, LONG_HEADER_FORM, QUIC_V1};
use initial::{INITIAL_PACKET_TYPE, LONG_PACKET_TYPE};
use judge::{Classified, classify, flight_fragments, judge};
#[doc(hidden)]
pub use judge::{Refusal, Verdict};
use policy::follow;
pub use policy::{Expected, Policy};
#[doc(hidden)]
pub use seam::{
    FirstFlight, HOLD_FLIGHT_BYTES, HOLD_FLIGHTS, HOLD_HELLO_BYTES, HOLD_LIFETIME,
    HOLD_TOTAL_BYTES, HoldInput, HoldPolicy, HoldRecord, HoldRoom, HoldStep, REPLAY_ENTRIES,
    Screening, first_flight, held_fragments, hold_input_key, hold_input_previous_key, judgement,
    sealed_initial,
};

/// The longest connection ID QUIC version 1 allows, in bytes.
///
/// The second sentence is what [`blind`] rests on: a length above this is not merely unusual, it is
/// a packet every version-1 endpoint is required to throw away.
///
//= https://www.rfc-editor.org/rfc/rfc9000#section-17.2
//# In QUIC version 1, this value MUST NOT exceed
//# 20 bytes.  Endpoints that receive a version 1 long header with a
//# value larger than 20 MUST drop the packet.
const MAX_CONNECTION_ID: usize = 20;

/// The smallest UDP payload that may carry an Initial packet, in bytes.
///
/// Anything below it is discarded by the server without a reply, so the gate has nothing to protect
/// there and skips the key derivation such a packet would otherwise cost it.
///
//= https://www.rfc-editor.org/rfc/rfc9000#section-14.1
//# A server MUST discard an Initial packet that is carried in a UDP
//# datagram with a payload that is smaller than the smallest allowed
//# maximum datagram size of 1200 bytes.
const MIN_INITIAL_DATAGRAM: usize = 1200;

/// The shortest Destination Connection ID a client's first Initial may carry.
///
/// Applied to every Initial the gate parses, ahead of decryption; [`classify`] says why.
///
//= https://www.rfc-editor.org/rfc/rfc9000#section-7.2
//# When an Initial packet is sent by a client that has not previously
//# received an Initial or Retry packet from the server, the client
//# populates the Destination Connection ID field with an unpredictable
//# value.  This Destination Connection ID MUST be at least 8 bytes in
//# length.
const MIN_CLIENT_CONNECTION_ID: usize = 8;

/// The value written over a refused datagram's Destination Connection ID length.
///
/// Any number above [`MAX_CONNECTION_ID`] would do; the largest a byte can hold is chosen so that
/// the intent reads as "not a length any version could accept" rather than as an off-by-one against
/// one version's ceiling.
const IMPOSSIBLE_CID_LENGTH: u8 = 0xff;

/// A UDP socket that hands quinn only the datagrams the gate admits.
///
/// Everything except [`AsyncUdpSocket::poll_recv`] is passed straight through, including the
/// capability answers. `max_receive_segments` sizes the buffers quinn hands the gate, and what is
/// under the gate answers 1, so each buffer holds one datagram: the layer of `quic::unbatch` over a
/// socket that joins datagrams (Linux with GRO), or a socket that joins none (macOS), with the mask
/// between when there is one, which passes the answer through. A socket that joins datagrams with
/// no layer between would have them cut short by a smaller answer. `may_fragment` controls whether
/// MTU discovery runs. So a wrapper that answered them itself would quietly change the transport.
///
/// It is the top of the server's stack of socket layers, so it is also where a panic in any of them
/// is caught: see [`Gate::try_send`] and [`Gate::poll_recv`].
#[derive(Debug)]
pub(crate) struct Gate {
    inner: Arc<dyn AsyncUdpSocket>,
    expected: Expected,
    /// Set by a panic in the receive path, or by the send panic past [`SEND_PANIC_LIMIT`], after
    /// which every receive fails.
    failed: AtomicBool,
    /// The panics [`Gate::try_send`] has caught. The server builds one gate, over its one socket
    /// (`quic::server`), so this is the count for the process.
    send_panics: AtomicU64,
}

/// What the doubling schedule of the send path's panic line counts (D97).
static SEND_PANICS: Sampler = Sampler::new();

/// How many panics in the send path the endpoint survives. A send that panics on every datagram
/// is a broken process: each panic drops a datagram, writes the panic hook's message and gives
/// quinn a send that seemed to succeed, and a peer that keeps sending keeps that going. Past this
/// count the endpoint fails as it does on a panic while receiving, which ends the process in order
/// for the service manager to restart.
const SEND_PANIC_LIMIT: u64 = 16;

/// Which path of the gate a panic stopped the endpoint in, for its line.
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

impl Gate {
    /// Wraps `inner`, judging against `expected`.
    pub(crate) fn new(inner: Arc<dyn AsyncUdpSocket>, expected: Expected) -> Self {
        Self {
            inner,
            expected,
            failed: AtomicBool::new(false),
            send_panics: AtomicU64::new(0),
        }
    }

    /// Fails every receive from now on, and writes the one line that says so, naming `side`.
    fn fail_endpoint(&self, side: Side) {
        if !self.failed.swap(true, Ordering::Relaxed) {
            error!(
                log_id = "5oyrlnag",
                side = side.name(),
                "a socket layer stopped on a panic; the endpoint stops"
            );
        }
    }

    /// Judges one datagram under the policy in force, with the hold when the policy has an ECH key,
    /// and blinds it unless it passes.
    ///
    /// `memory` is the policy and the hold, locked once for the whole batch, so the batch reads the
    /// policy only under the lock a reload swaps it under ([`Expected::set`] says why). A policy
    /// that is off passes the datagram untouched.
    ///
    /// Under a key, a first Initial is copied into the hold before it is blinded in the batch, so
    /// quinn never sees it there; if its flight is admitted, the copy is what quinn receives, from
    /// the next receive call. The clock is read the first time a batch has a first Initial in it.
    fn screen_holding(
        &self,
        meta: &RecvMeta,
        datagram: &mut [u8],
        memory: &mut Memory,
        now: &mut Option<Instant>,
    ) {
        if !memory.policy.is_on() {
            return;
        }
        match screen_one(memory, meta, datagram, now, &mut log_drop) {
            Screened::Passed => {}
            Screened::Refused(refusal) => {
                log_refusal(meta.addr, &refusal);
                blind(datagram);
            }
            Screened::Released => {
                self.expected.0.releasing.store(true, Ordering::Release);
                blind(datagram);
            }
            Screened::Held | Screened::Dropped => blind(datagram),
        }
    }

    /// Hands quinn the datagrams of admitted flights, one per buffer, and says how many.
    ///
    /// Each goes into a buffer of its own with `stride` equal to its length, so quinn reads it as
    /// one datagram. The buffers the gate is handed each hold the largest datagram quinn accepts
    /// times the segment count the gate answers (quinn's `RecvState::new`), and one that would not
    /// fit is dropped rather than cut, which a datagram the socket itself received never needs.
    fn deliver(&self, bufs: &mut [IoSliceMut<'_>], metas: &mut [RecvMeta]) -> usize {
        let mut memory = self.expected.memory();
        let room = bufs.len().min(metas.len());
        let mut delivered = 0;
        while delivered < room {
            let Some(held) = memory.hold.pop_released() else {
                break;
            };
            let length = held.bytes.len();
            let Some(slot) = bufs[delivered].get_mut(..length) else {
                continue;
            };
            slot.copy_from_slice(&held.bytes);
            let mut meta = held.meta;
            meta.len = length;
            meta.stride = length;
            metas[delivered] = meta;
            delivered += 1;
        }
        self.expected
            .0
            .releasing
            .store(!memory.hold.released.is_empty(), Ordering::Release);
        delivered
    }
}

/// Logs one refused datagram.
///
/// DEBUG: it fires once per refused datagram, which a peer repeats at will (D97).
fn log_refusal(remote: SocketAddr, refusal: &Refusal) {
    match refusal {
        Refusal::Version(version) => debug!(
            %remote,
            version = format_args!("{version:#010x}"),
            "dropping a QUIC packet: the SNI gate answers no version but 1"
        ),
        Refusal::ShortConnectionId(length) => debug!(
            %remote,
            connection_id_length = length,
            "dropping an Initial packet: its destination connection ID is shorter than \
             eight bytes"
        ),
        Refusal::Frames => debug!(
            %remote,
            "dropping an Initial packet: it carries frames an Initial packet may not"
        ),
        Refusal::TooLong => debug!(
            %remote,
            "dropping an Initial packet: its CRYPTO frames reach past what libssl reads"
        ),
        Refusal::Conflict => debug!(
            %remote,
            "dropping an Initial packet: two of its CRYPTO frames carry different bytes at one \
             offset"
        ),
        Refusal::NotClientHello => debug!(
            %remote,
            "dropping an Initial packet: its first handshake message is not a ClientHello"
        ),
        Refusal::Anonymous => debug!(
            %remote,
            "dropping a handshake: its ClientHello carries no server_name"
        ),
        Refusal::OtherName(name) => debug!(
            %remote,
            server_name = %escaped_bytes(name),
            "dropping a handshake: its server_name is not one this server answers to"
        ),
    }
}

/// Logs one first flight the hold dropped.
///
/// One line per flight, however many datagrams it had (D97), at DEBUG for the reason
/// [`log_refusal`] gives.
fn log_drop(remote: SocketAddr, dropped: Dropped) {
    let why = match &dropped {
        Dropped::NotClientHello => "its first handshake message is not a ClientHello",
        Dropped::UnreadableExtensions => "its ClientHello's extension block does not parse",
        Dropped::TooLong => "its ClientHello is longer than libssl reads",
        Dropped::Conflict => "two of its packets carry different bytes at one offset",
        Dropped::Frames => "a packet of it carries frames an Initial packet may not",
        Dropped::Unmatched => "one of its packets is one quinn would not read as the gate reads it",
        Dropped::EchNotOpened => {
            "its ECH extension names no configured key, does not open under the one it names, or \
             is not a well-formed outer extension"
        }
        Dropped::Replayed => "its ECH was already admitted from another address",
        Dropped::EchRequired => "it carries no ECH extension and security.require_ech is on",
        Dropped::Anonymous => "its ClientHello carries no server_name",
        Dropped::OtherName(_) => "its server_name is not one this server answers to",
        Dropped::Expired => "its ClientHello did not complete in time",
        Dropped::Evicted => "the hold was full and this was its oldest flight",
        Dropped::TooBig => "it outgrew the bytes one held flight may take",
    };
    match dropped {
        Dropped::OtherName(name) => debug!(
            %remote,
            server_name = %escaped_bytes(&name),
            "dropping a first flight: {why}"
        ),
        _ => debug!(%remote, "dropping a first flight: {why}"),
    }
}

/// What the gate makes of one datagram under `memory`'s policy, which is on: without an ECH key the
/// stateless judgement, with one the hold.
///
/// The one screening function, called by the socket path and by [`Screening`]. `now` is the arrival
/// time, read from the clock the first time it is needed when it is `None`. Every flight the hold
/// drops is reported once through `report`.
fn screen_one(
    memory: &mut Memory,
    meta: &RecvMeta,
    datagram: &[u8],
    now: &mut Option<Instant>,
    report: &mut dyn FnMut(SocketAddr, Dropped),
) -> Screened {
    if memory.policy.ech.is_none() {
        return match judge(datagram, &memory.policy.names) {
            Verdict::Pass => Screened::Passed,
            Verdict::Refuse(refusal) => Screened::Refused(refusal),
        };
    }
    match classify(datagram, true) {
        Classified::Pass => Screened::Passed,
        Classified::Refuse(refusal) => Screened::Refused(refusal),
        Classified::Opened { dcid, first, more } => {
            let packets: Vec<_> = std::iter::once(&first)
                .chain(more.iter().flatten())
                .map(|opened| opened.packet.clone())
                .collect();
            let arrival = Arrival {
                now: *now.get_or_insert_with(Instant::now),
                meta: *meta,
                datagram,
                dcid,
                packets: &packets,
            };
            let fragments = match &more {
                Some(more) => flight_fragments(&first.frames, more).ok_or(Dropped::Frames),
                None => Err(Dropped::Unmatched),
            };
            memory.take(
                &arrival,
                fragments.as_deref().map_err(Dropped::clone),
                report,
            )
        }
    }
}

impl AsyncUdpSocket for Gate {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    /// Sends through the layers under the gate, and drops the datagram on a panic in them.
    ///
    /// quinn calls this inside the lock of a connection's driver, or of the endpoint's driver for a
    /// stateless answer, and a panic that left this function would end the process; the module
    /// documentation of `congestion::guard` gives that chain. What a send of the layers under the
    /// gate changes, layer by layer: the gate and `quic::unbatch` pass the transmit on and change
    /// nothing; the mask takes its spare buffer out of its lock and puts it back, so a panic loses
    /// that buffer and the next send grows a new one; forward error correction changes the sender
    /// state of the one flow the destination names, under that flow's lock, which every later call
    /// takes over from a panicked holder. No state of the endpoint is left half changed, so the
    /// datagram is dropped, as if lost on the path, and the endpoint goes on.
    ///
    /// An error is not returned instead. quinn's connection driver ends on a send error without
    /// closing the connection (quinn 0.11.12 `ConnectionDriver::poll`), which then has no driver
    /// and no idle timer, and a connection that has authenticated would keep its slot for good.
    ///
    /// Each caught panic also writes the panic hook's message, and quinn takes the dropped datagram
    /// as sent, so a send that panics every time is not ended by the connection's idle timeout
    /// while its peer keeps sending. So the seventeenth caught panic ([`SEND_PANIC_LIMIT`]) fails
    /// the endpoint as a panic while receiving does: [`Gate::poll_recv`] returns an error from its
    /// next call, which the next datagram to the port brings, and the process exits in order.
    ///
    /// The cost on the path without a panic is the `catch_unwind`, a call with an unwind landing
    /// pad. `AssertUnwindSafe`: the state a panic leaves is the one described above, which each
    /// later call reads as it reads any state.
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        catch_unwind(AssertUnwindSafe(|| self.inner.try_send(transmit))).unwrap_or_else(|_| {
            let caught = self.send_panics.fetch_add(1, Ordering::Relaxed) + 1;
            if caught > SEND_PANIC_LIMIT {
                self.fail_endpoint(Side::Send);
            }
            if let Some(panics) = SEND_PANICS.record() {
                error!(
                    log_id = "8vd0bqqa",
                    destination = %transmit.destination,
                    panics,
                    "a socket layer stopped on a panic while sending; the datagram is dropped, \
                     further ones are logged as the count doubles"
                );
            }
            Ok(())
        })
    }

    /// Receives through the layers under the gate, then judges what was received; a panic in any of
    /// it fails the endpoint, as does the send panic past [`SEND_PANIC_LIMIT`].
    ///
    /// quinn calls this inside the endpoint driver's lock, and `Expected::memory` gives the chain
    /// by which a panic that left this function would end the process. The state a receive changes
    /// belongs to the endpoint, in every layer: the gate's hold and replay record, the mask's set
    /// of admitted tails, the queue and receive buffers of forward error correction and the
    /// decoders of its flows, and the buffers `quic::unbatch` hands up from. A panic can leave any
    /// of them half changed for every connection, so the endpoint does not go on: this returns an
    /// error, now and on every later call. quinn's endpoint driver ends on it without a panic, its
    /// `Drop` takes the lock that is not poisoned, and every connection ends. The accept loop then
    /// ends with `Stopped::EndpointLost`, and the process exits through its shutdown path with an
    /// error line and a failure status, which the service manager restarts (D124). Code under the
    /// lock must still not panic on any input; this only makes the end orderly.
    ///
    /// The cost on the path without a panic is one relaxed load and the `catch_unwind`.
    /// `AssertUnwindSafe`: after a panic nothing of the receive path runs again.
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.failed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(receive_failed()));
        }
        catch_unwind(AssertUnwindSafe(|| self.receive(cx, bufs, metas))).unwrap_or_else(|_| {
            self.fail_endpoint(Side::Receive);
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

/// The error every receive returns once a panic has failed the endpoint.
fn receive_failed() -> io::Error {
    io::Error::other("a socket layer stopped on a panic")
}

impl Gate {
    /// The receive path of [`AsyncUdpSocket::poll_recv`], inside its boundary.
    fn receive(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // A closed gate admits no Initial and delivers nothing from the hold; `Expected::close`
        // says why.
        if self.expected.closed() {
            let count = std::task::ready!(self.inner.poll_recv(cx, bufs, metas))?;
            for (meta, buf) in metas.iter().zip(bufs.iter_mut()).take(count) {
                each_datagram(meta, buf, |datagram| {
                    if starts_with_an_initial(datagram) {
                        blind(datagram);
                    }
                });
            }
            return Poll::Ready(Ok(count));
        }

        // The datagrams of flights the hold admitted go first, ahead of the socket. They were
        // released inside an earlier call of this function, which returned `Ready`, and quinn's
        // endpoint driver calls again after every `Ready`: `RecvState::poll_socket` loops until the
        // socket is `Pending`, and when its work limiter stops the loop first it reports
        // `keep_going` and the driver wakes itself. So a release needs no waker of its own and
        // waits for no timer.
        if self.expected.0.releasing.load(Ordering::Acquire) {
            let delivered = self.deliver(bufs, metas);
            if delivered > 0 {
                return Poll::Ready(Ok(delivered));
            }
        }

        let count = std::task::ready!(self.inner.poll_recv(cx, bufs, metas))?;

        // A gate that is off takes no lock.
        if !self.expected.any() {
            return Poll::Ready(Ok(count));
        }

        let mut memory = self.expected.memory();
        let mut now = None;
        for (meta, buf) in metas.iter().zip(bufs.iter_mut()).take(count) {
            each_datagram(meta, buf, |datagram| {
                self.screen_holding(meta, datagram, &mut memory, &mut now);
            });
        }

        Poll::Ready(Ok(count))
    }
}

/// Calls `screen` on each datagram of one received buffer.
///
/// As quinn's own receive loop walks a buffer: `len` bytes holding datagrams `stride` bytes apart,
/// the last one possibly shorter. The server's layers receive one datagram per buffer
/// (`crate::quic::unbatch`), so the walk is one datagram there, and it keeps the gate correct over
/// any socket. A datagram the gate holds or refuses is blinded where it lies rather than cut out;
/// see the module documentation. The obfuscation layer under the gate walks a buffer the same way
/// (`crate::quic::obfuscation`).
pub(crate) fn each_datagram(meta: &RecvMeta, buf: &mut [u8], screen: impl FnMut(&mut [u8])) {
    // `len` is at most the buffer's length, so the slice is in range, and a zero stride, which
    // `chunks_mut` would panic on, is read as one.
    let len = meta.len.min(buf.len());
    buf[..len].chunks_mut(meta.stride.max(1)).for_each(screen);
}

/// Whether the first packet of `datagram` is an Initial, read off its first byte alone: the long
/// header form with packet type 0, which is the Initial type in every version quinn's endpoint
/// accepts (QUIC v1 and the drafts 29 to 34). The version is not read, so a long header of any
/// other version with these bits counts too, and dropping that one changes nothing a closed
/// endpoint would have done with it. The obfuscation layer under the gate reads an Initial the same
/// way (`crate::quic::obfuscation`).
pub(crate) fn starts_with_an_initial(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|first| {
        first & LONG_HEADER_FORM != 0 && first & LONG_PACKET_TYPE == INITIAL_PACKET_TYPE
    })
}

/// Makes quinn's packet decoder reject a datagram before it can answer it.
///
/// Overwrites the Destination Connection ID Length field with a value RFC 9000 §17.2 obliges every
/// version-1 endpoint to drop the packet over (quoted at [`MAX_CONNECTION_ID`]). quinn's decoder
/// reads that field right after the four version bytes, and rejects it before it acts on the
/// version or reads the packet type, the token or the payload, so the rejection does not depend on
/// anything else in the packet being well formed, and the decoder answers it by returning rather
/// than by replying. A datagram too short to hold that byte is one quinn already drops without a
/// reply.
fn blind(datagram: &mut [u8]) {
    if let Some(length) = datagram.get_mut(DCID_LENGTH_OFFSET) {
        *length = IMPOSSIBLE_CID_LENGTH;
    }
}

/// What the gate with the hold did with one datagram.
///
/// Hidden, and public for [`Screening`]'s callers.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screened {
    /// Handed to quinn unchanged.
    Passed,
    /// Refused without the hold, as the stateless gate refuses it.
    Refused(Refusal),
    /// Held: quinn does not see it unless its flight is admitted.
    Held,
    /// It completed its flight, which was admitted: every datagram of the flight is waiting for
    /// [`Screening::released`].
    Released,
    /// Its flight was dropped, and with it every datagram the flight held.
    Dropped,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quicapi;
    use crate::tls::{EchKey, EchKeySet};
    use std::time::Duration;

    /// A policy with the one ECH key `key` and no names.
    fn keyed(key: Arc<EchKey>) -> Policy {
        Policy::new(Names::new(&[]), Some(Arc::new(EchKeySet::new(key))), false)
    }

    #[test]
    fn a_replaced_list_is_what_the_next_datagram_is_judged_against() {
        let expected = Expected::new(Names::new(&["old.example".to_owned()]));
        assert!(expected.current().names().accepts("old.example"));

        expected.set(Names::new(&["new.example".to_owned()]));
        assert!(!expected.current().names().accepts("old.example"));
        assert!(expected.current().names().accepts("new.example"));
    }

    /// The flag is what `poll_recv` reads before it takes the lock, so it has to follow `set` in
    /// both directions or a reload would either be ignored or turn the gate off.
    #[test]
    fn the_flag_beside_the_list_follows_every_replacement() {
        let expected = Expected::new(Names::new(&[]));
        assert!(!expected.any(), "an empty list is the gate being off");

        expected.set(Names::new(&["proxy.example".to_owned()]));
        assert!(expected.any(), "a name was added, so the gate is on");

        expected.set(Names::new(&[]));
        assert!(!expected.any(), "the list was emptied, so the gate is off");

        assert!(
            Expected::new(Names::new(&["proxy.example".to_owned()])).any(),
            "a handle built on a non-empty list starts open"
        );
    }

    /// Under an ECH key the header rules still refuse a datagram before the hold sees it, as they
    /// do without one.
    #[test]
    fn the_header_rules_refuse_under_a_key_too() {
        let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("a key"));
        let mut screening = Screening::new(keyed(key));
        let mut datagram = sealed_initial(&[0x51; 8], 0, &[0x01]);
        datagram[1..5].copy_from_slice(&2u32.to_be_bytes());
        let from = SocketAddr::from(([127, 0, 0, 1], 4433));
        let (screened, drops) = screening.receive(Duration::ZERO, from, &datagram);
        assert_eq!(screened, Screened::Refused(Refusal::Version(2)));
        assert!(drops.is_empty() && screening.flights() == 0);
    }

    /// A reload that removes the key leaves no flight held, on the socket path: a flight the
    /// receive path put in the hold under the key is gone once [`Expected::set`] installs a policy
    /// without one, and the next datagram is judged under the new policy, which with no names
    /// either is the gate switched off, so quinn gets it untouched.
    ///
    /// The receive path reads the policy only under the lock `set` swaps it under, so no receive
    /// call can screen under a key the reload has already removed. What can strand a flight is a
    /// `set` that swaps the policy and leaves the hold as it was, which this drives.
    #[tokio::test]
    async fn a_reload_that_removes_the_key_leaves_no_flight_held() {
        let key = Arc::new(EchKey::generate("public.example", 7, 0).expect("a key"));
        let expected = Expected::new(keyed(key));
        let runtime = quicapi::default_runtime().expect("a tokio runtime");
        let socket = runtime
            .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").expect("bind"))
            .expect("wrap");
        let gate = Gate::new(socket, expected.clone());
        let meta = |datagram: &[u8]| RecvMeta {
            addr: SocketAddr::from(([127, 0, 0, 1], 4433)),
            len: datagram.len(),
            stride: datagram.len(),
            ..RecvMeta::default()
        };

        // The first four bytes of a ClientHello that declares 256: a flight the hold keeps until
        // the rest arrives.
        let first = sealed_initial(&[0x51; 8], 0, &[0x06, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00]);
        let mut datagram = first.clone();
        gate.screen_holding(
            &meta(&first),
            &mut datagram,
            &mut expected.memory(),
            &mut None,
        );
        assert_eq!(expected.memory().hold.flights(), 1, "the flight is held");
        assert_ne!(datagram, first, "a held datagram is blinded in the batch");

        expected.set(Names::new(&[]));
        assert_eq!(expected.memory().hold.flights(), 0, "a flight was stranded");

        let next = sealed_initial(&[0x52; 8], 0, &[0x06, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00]);
        let mut datagram = next.clone();
        gate.screen_holding(
            &meta(&next),
            &mut datagram,
            &mut expected.memory(),
            &mut None,
        );
        assert_eq!(datagram, next, "the gate is off, so quinn gets it as sent");
        assert_eq!(expected.memory().hold.flights(), 0);
    }

    /// A socket under the gate whose send and receive panic while `panics` is set, and count how
    /// often they ran.
    #[derive(Debug, Default)]
    struct Panicking {
        panics: AtomicBool,
        sends: std::sync::atomic::AtomicUsize,
        receives: std::sync::atomic::AtomicUsize,
    }

    impl AsyncUdpSocket for Panicking {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!("the tests call the socket directly")
        }

        fn try_send(&self, _: &Transmit) -> io::Result<()> {
            self.sends.fetch_add(1, Ordering::Relaxed);
            assert!(
                !self.panics.load(Ordering::Relaxed),
                "the test's send panic"
            );
            Ok(())
        }

        fn poll_recv(
            &self,
            _: &mut Context,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            self.receives.fetch_add(1, Ordering::Relaxed);
            assert!(
                !self.panics.load(Ordering::Relaxed),
                "the test's receive panic"
            );
            Poll::Ready(Ok(0))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 4433)))
        }
    }

    fn transmit(contents: &[u8]) -> Transmit<'_> {
        Transmit {
            destination: SocketAddr::from(([127, 0, 0, 1], 4433)),
            ecn: None,
            contents,
            segment_size: None,
            src_ip: None,
        }
    }

    /// A panic in a send under the gate drops that datagram and nothing else: the call reports it
    /// sent, so quinn's driver goes on, and the next send runs the layers again.
    #[test]
    fn a_panic_while_sending_drops_the_datagram_and_the_endpoint_goes_on() {
        let inner = Arc::new(Panicking::default());
        let gate = Gate::new(inner.clone(), Expected::new(Names::new(&[])));
        inner.panics.store(true, Ordering::Relaxed);
        assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
        inner.panics.store(false, Ordering::Relaxed);
        assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
        assert_eq!(inner.sends.load(Ordering::Relaxed), 2);
    }

    /// Sixteen caught send panics leave the endpoint receiving; the seventeenth fails it, so the
    /// next receive returns an error without running the layers under the gate, and the endpoint's
    /// one line names the send side.
    #[test]
    fn the_seventeenth_send_panic_fails_the_endpoint() {
        let inner = Arc::new(Panicking::default());
        let gate = Gate::new(inner.clone(), Expected::new(Names::new(&[])));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut metas = [RecvMeta::default()];
        let mut buf = [0u8; 64];
        let mut receive = |gate: &Gate| {
            let mut bufs = [IoSliceMut::new(&mut buf)];
            gate.poll_recv(&mut cx, &mut bufs, &mut metas)
        };
        inner.panics.store(true, Ordering::Relaxed);
        let logged = crate::logfmt::captured("volto=error", || {
            for _ in 0..SEND_PANIC_LIMIT {
                assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
            }
        });
        assert!(!logged.contains("5oyrlnag"), "{logged}");
        inner.panics.store(false, Ordering::Relaxed);
        assert!(matches!(receive(&gate), Poll::Ready(Ok(0))));

        inner.panics.store(true, Ordering::Relaxed);
        let logged = crate::logfmt::captured("volto=error", || {
            assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
            assert!(gate.try_send(&transmit(&[0x40; 40])).is_ok());
        });
        assert_eq!(logged.matches("5oyrlnag").count(), 1, "{logged}");
        assert!(logged.contains("side=\"send\""), "{logged}");
        inner.panics.store(false, Ordering::Relaxed);
        assert!(matches!(receive(&gate), Poll::Ready(Err(_))));
        assert_eq!(inner.receives.load(Ordering::Relaxed), 1);
    }

    /// A panic in a receive under the gate fails the endpoint: that call and every later one
    /// return an error, and the layers under the gate do not run again.
    #[test]
    fn a_panic_while_receiving_fails_every_receive_after_it() {
        let inner = Arc::new(Panicking::default());
        let gate = Gate::new(inner.clone(), Expected::new(Names::new(&[])));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut metas = [RecvMeta::default()];
        let mut buf = [0u8; 64];
        let mut receive = |gate: &Gate| {
            let mut bufs = [IoSliceMut::new(&mut buf)];
            gate.poll_recv(&mut cx, &mut bufs, &mut metas)
        };
        assert!(matches!(receive(&gate), Poll::Ready(Ok(0))));
        inner.panics.store(true, Ordering::Relaxed);
        assert!(matches!(receive(&gate), Poll::Ready(Err(_))));
        inner.panics.store(false, Ordering::Relaxed);
        assert!(matches!(receive(&gate), Poll::Ready(Err(_))));
        assert_eq!(inner.receives.load(Ordering::Relaxed), 2);
    }

    /// The closed gate's rule reads the header form and the packet type and nothing else: an
    /// Initial with or without the fixed bit, and not a 0-RTT, Handshake, Retry or short-header
    /// packet, nor an empty datagram.
    #[test]
    fn only_a_long_header_of_type_zero_starts_with_an_initial() {
        for first in [0xc0u8, 0x80, 0xcf, 0x8f] {
            assert!(starts_with_an_initial(&[first, 0, 0, 0, 1]), "{first:#x}");
        }
        for first in [0xd0u8, 0xe0, 0xf0, 0x40, 0x00, 0x7f] {
            assert!(!starts_with_an_initial(&[first, 0, 0, 0, 1]), "{first:#x}");
        }
        assert!(!starts_with_an_initial(&[]));
    }

    #[test]
    fn blinding_writes_a_connection_id_length_no_version_allows() {
        let mut datagram = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 0x08];
        blind(&mut datagram);

        assert_eq!(datagram[DCID_LENGTH_OFFSET], IMPOSSIBLE_CID_LENGTH);
        assert!(usize::from(datagram[DCID_LENGTH_OFFSET]) > MAX_CONNECTION_ID);
        // Nothing else moved: the datagram keeps its length and its first bytes.
        assert_eq!(
            &datagram[..DCID_LENGTH_OFFSET],
            &[0xc0, 0x00, 0x00, 0x00, 0x01]
        );
    }

    /// A flight dropped as `Unmatched` is reported at DEBUG with the reason an operator reads, the
    /// peer's address beside it.
    #[test]
    fn an_unmatched_flight_is_logged_with_its_reason() {
        let remote = SocketAddr::from(([127, 0, 0, 1], 4433));
        let logged = crate::logfmt::captured("volto=debug", || {
            log_drop(remote, Dropped::Unmatched);
        });
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 1, "{logged}");
        assert!(
            lines[0].contains(
                " DEBUG volto::gate: dropping a first flight: one of its packets is one \
                 quinn would not read as the gate reads it remote=127.0.0.1:4433"
            ),
            "{logged}"
        );
    }

    /// Total on any input, including one with no room for the byte it writes.
    #[test]
    fn blinding_a_datagram_too_short_to_carry_a_header_changes_nothing() {
        for length in 0..DCID_LENGTH_OFFSET {
            let mut datagram = vec![0xc0; length];
            blind(&mut datagram);
            assert_eq!(datagram, vec![0xc0; length]);
        }
    }
}
