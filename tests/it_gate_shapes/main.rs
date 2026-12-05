//! Shapes the SNI gate has to get right (D106).
//!
//! `it_sni_gate` asks whether the gate admits the right *names*, with real
//! clients. This binary spells Initial packets by hand and asks three questions
//! around that, all through the [`judgement`] seam the socket path itself calls,
//! which opens each packet with the server's own Initial key code.
//! [`nameless_crypto`], rustls's Initial key code, only builds the packets.
//!
//! **Is a first flight judged by its name and by nothing else?** A client has a
//! great deal of freedom in how its first packet is laid out, and none of it may
//! move the verdict; and a later Initial of an admitted handshake, keyed by the
//! first packet rather than by the connection ID it now carries, must not be
//! mistaken for a stranger.
//!
//! **Does a first flight from a real stack read the way the builders say it
//! does?** A parser can agree with its own builder while disagreeing with the
//! wire. So a real quinn client's first datagram is captured off a socket that
//! never answers and judged, and a real aioquic first flight is pinned here as
//! bytes.
//!
//! **What still answers a stranger with the gate on?** The gate judges a
//! datagram's first packet, and some of what it refuses is decided without a
//! name: since only a first Initial is keyed by the connection ID written in
//! it, a Destination Connection ID shorter than the eight bytes RFC 9000 §7.2
//! requires, which quinn answers with a CONNECTION_CLOSE before a single frame
//! is read, and a frame no Initial may carry, which quinn closes over. (The
//! other nameless refusal, a version in the long header, is probed in
//! `it_sni_gate`.) Everything else it passes reaches quinn, and an Initial
//! carrying an ack-eliciting frame draws an acknowledgement whether or not it
//! names anybody. The probes below send the refused shapes at a server with
//! the gate on and assert silence, each paired with the same datagram sent at
//! a server with the gate *off*, which is what proves the probe is well formed
//! enough to be answered at all: a probe that draws nothing either way has
//! tested nothing. The three nameless shapes still answered without an ECH
//! key, the residue D106 accepts, are pinned as answered.
//!
//! The seed corpus of `fuzz/fuzz_targets/gate.rs` is written from here too,
//! with the same builders, so that a verdict a seed was built for is a red test
//! rather than a corpus that quietly stops covering anything.

mod builders;
#[path = "../common/mod.rs"]
mod common;
mod hold;
mod judgement;
mod seeds;
mod wire;

use std::assert_matches;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use common::{
    ALLOW_PRIVATE, CLIENT_IDLE, GATE_LOCALHOST, Leg, Offer, Relayed, SharedBuffer, TIMEOUT,
    TempDir, TestServer, bulk_alpn, endpoint_from, impatient_rustls, nameless_crypto, roots_of,
    rustls_client, udp_answer, udp_answers, udp_first_answer, udp_relay,
};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group;
use volto::gate::{
    Dropped, FirstFlight, HOLD_FLIGHT_BYTES, HOLD_FLIGHTS, HOLD_HELLO_BYTES, HOLD_LIFETIME,
    HOLD_TOTAL_BYTES, HoldInput, HoldStep, Names, Policy, REPLAY_ENTRIES, Refusal, Screened,
    Screening, Verdict, first_flight, held_fragments, hold_input_key, hold_input_previous_key,
    judgement, sealed_initial,
};
use volto::quicapi::{self, ConnectionId};
use volto::tls::{EchKey, EchKeySet};
use volto::varint::put_varint;

use builders::*;

/// How long a server is given to prove it is not answering.
///
/// Long enough that a loaded machine cannot pass a probe by being slow, short
/// enough that the probes here stay well inside the harness timeout.
const PATIENCE: Duration = Duration::from_secs(2);

/// The QUIC version this server speaks.
const QUIC_V1: u32 = 0x0000_0001;

/// Header Form bit: set on a long header (RFC 9000 §17).
const LONG_HEADER_FORM: u8 = 0x80;

/// The smallest UDP payload that may carry an Initial packet (RFC 9000 §14.1).
const MIN_INITIAL_DATAGRAM: usize = 1200;

/// The longest connection ID QUIC version 1 allows (RFC 9000 §17.2).
const MAX_CONNECTION_ID: usize = 20;

/// The shortest Destination Connection ID a client's first Initial may carry
/// (RFC 9000 §7.2).
const MIN_CLIENT_CONNECTION_ID: usize = 8;

/// The TLS `client_hello` handshake message type (RFC 8446 §4).
const CLIENT_HELLO: u8 = 1;

/// The TLS `server_name` extension type (RFC 6066 §3).
const SERVER_NAME_EXTENSION: u16 = 0;

/// The `host_name` NameType of a `server_name` entry (RFC 6066 §3).
const HOST_NAME: u8 = 0;

/// The connection ID a client chooses for its first packet, and the one the
/// server answers with.
const CLIENT_CID: [u8; 8] = [0xaa; 8];
const SERVER_CID: [u8; 8] = [0xbb; 8];

/// A name the list holds, and one it does not.
const LISTED: &str = "listed.example";
const UNLISTED: &str = "other.example";

// The body of `fuzz/fuzz_targets/hold.rs`, which this binary compiles as a
// module, so the target's oracles run here on stable, on every seed below.
#[path = "../../fuzz/fuzz_targets/hold/body.rs"]
mod hold_target;
