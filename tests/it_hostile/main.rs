//! The hostile-peer matrix: what a peer that has proved nothing can make this server do, and which
//! bound answers each attempt.
//!
//! Most rows below are pinned elsewhere and only cited; the tests in this file are the rows that
//! had no pin.
//!
//! # The matrix
//!
//! "Bound" names the constant or configuration key that answers the attempt and the source it lives
//! in; "on the wire" is what the peer actually observes, since that is all these tests may assert.
//!
//! | # | What the peer does | Bound | On the wire | Pinned by |
//! |---|---|---|---|---|
//! | a | Starts a QUIC handshake and abandons it, retransmitting Initials so the transport never sees it as idle | `max_idle_timeout` around `incoming.await`, plus the `max_connections` slot the accept loop takes before it (`src/quic/server.rs`) | CONNECTION_CLOSE APPLICATION_ERROR (0x0c) with no reason -- dropping the `Connecting` closes it, which is neither a CONNECTION_REFUSED nor silence; the slot comes back, so a newcomer draws no Retry | `it_handshake::a_quic_handshake_that_never_completes_gives_its_slot_back` |
//! | a2 | Completes the QUIC handshake but permits no unidirectional streams, so the HTTP/3 handshake cannot finish | `max_idle_timeout` on `h3api::Connection::handshake`, in `Handle::start` (`src/h3/handle.rs`) | CONNECTION_CLOSE H3_STREAM_CREATION_ERROR (0x103) | `it_handshake::a_peer_that_permits_no_unidirectional_streams_is_hung_up_on` |
//! | b | Completes both handshakes and then says nothing, answering keep-alives | `SILENCE_FACTOR * max_idle_timeout` from the handshake, never re-armed (`src/conn.rs`, D76) | CONNECTION_CLOSE H3_NO_ERROR (0x100) | `it_handshake::a_peer_that_never_sends_a_request_is_closed_by_the_bound`; slot return through the `Registration` guard in [`goodbyes::a_peer_that_closes_before_it_says_anything_frees_its_slot`]; shipped numbers in [`shipped::the_shipped_bound_closes_a_silent_peer`] |
//! | c | Opens one request stream per idle period, a byte on each, never a whole request | The same deadline: it is absolute, so opening streams buys no time (`src/conn.rs`) | CONNECTION_CLOSE H3_NO_ERROR two idle timeouts after the *handshake* | `it_handshake::opening_request_streams_does_not_extend_the_bound`; shipped numbers in [`shipped::the_shipped_bound_is_not_extended_by_new_streams`] |
//! | c2 | Authenticates once and then idles for ever | None -- the bound is lifted for the life of the connection (`Context.authenticated`) | Nothing; the connection stays usable | `it_handshake::an_authenticated_connection_is_not_bounded` |
//! | d | Opens a request stream and stalls before its HEADERS arrive -- or a batch of them at once, past authentication where no connection bound is left | One `max_idle_timeout` per stream, in `Resolver::resolve` (`src/h3/stream.rs`, D76 M2) | RESET_STREAM + STOP_SENDING H3_REQUEST_INCOMPLETE (0x10d) on every one of them; the connection carries on | `it_handshake::a_request_that_stalls_before_its_headers_is_reset`, `it_handshake::a_batch_of_stalled_requests_is_reset_stream_by_stream` |
//! | d2 | Opens a unidirectional stream and never completes its type varint -- or all sixteen of its allowance at once | One `max_idle_timeout` on `read_stream_type` (`src/h3/control.rs`), concurrently per stream | STOP_SENDING H3_STREAM_CREATION_ERROR on each; the credit comes back; the connection carries on | [`hardening::a_unidirectional_stream_that_never_names_its_type_is_abandoned`], [`uni_allowance::a_stalled_uni_stream_allowance_is_reclaimed`] |
//! | e | Announces a HEADERS frame larger than one frame may be | `MAX_BUFFERED_FRAME` = `MAX_FIELD_SECTION_SIZE` = 64 KiB (`src/h3/frame.rs`) | STOP_SENDING H3_EXCESSIVE_LOAD (0x107), then 431; the connection carries on | `it_settings::an_oversized_header_section_is_refused` |
//! | e2 | Announces full-sized HEADERS on stream after stream and finishes none | `HEADERS_BUFFER_BUDGET` = 1 MiB per connection (`src/h3/mod.rs`, D77) | 431 + H3_EXCESSIVE_LOAD on the request past the budget only; sixteen at once are all served | [`hardening::headers_buffered_across_a_connection_are_bounded`], [`hardening::a_request_past_the_buffering_budget_costs_only_that_request`] |
//! | e3 | Fills that budget with request streams, then sends its own well-formed control frames | The control stream has an unshared budget (`BufferBudget::unshared`), so its frames cannot be the ones refused -- a refusal there could only be a connection error | Nothing: the control frames are accepted and the connection lives | [`control_budget::the_control_stream_does_not_share_the_request_buffering_budget`] |
//! | f | Grants no flow-control window, so it never reads its 407/403/431/501 | One `max_idle_timeout` per refusal write, in `Stream::respond_within` (`src/h3/stream.rs`) | RESET_STREAM H3_REQUEST_CANCELLED (0x10c); the connection carries on | [`hardening::a_refusal_the_peer_will_not_take_is_reset`], [`hardening::a_431_the_peer_will_not_take_is_reset`]; shipped numbers in [`shipped::the_shipped_write_deadline_ends_an_unread_refusal`] |
//! | g | Guesses credentials down one connection | `[security] max_auth_failures` (0 disables), counted *before* the 407 is written (`src/conn.rs`) | CONNECTION_CLOSE 0x10b (`h3api::AUTH_FAILURE_LIMIT_CODE`), at once rather than after the bounded write | [`hardening::repeated_authentication_failures_close_the_connection`], [`hardening::a_peer_that_never_reads_its_407_still_spends_its_budget`], [`hardening::a_zero_budget_disables_the_cap`] |
//! | h | Opens more than sixteen unidirectional streams | `MAX_PEER_UNI_STREAMS` = 16, a transport parameter (`src/quic/transport.rs`) | The seventeenth is never granted: no credit, so no stream and nothing to refuse | [`uni_allowance::sixteen_is_all_the_unidirectional_streams_a_peer_gets`] |
//! | i | Opens a unidirectional stream of an unknown type | RFC 9114 §6.2: unknown types are aborted, never a connection error (`src/h3/control.rs`) | STOP_SENDING H3_STREAM_CREATION_ERROR; the connection carries on | [`uni_refused::a_unidirectional_stream_of_an_unknown_type_costs_one_stream`] |
//! | i2 | Opens a second control stream, a client-initiated push stream, or closes its control stream cleanly | RFC 9114 §6.2.1/§6.2.2 (`src/h3/control.rs`) | CONNECTION_CLOSE H3_STREAM_CREATION_ERROR for the first two, H3_CLOSED_CRITICAL_STREAM (0x104) for the third | [`uni_refused::unidirectional_streams_that_break_a_critical_stream_rule_end_the_connection`] |
//! | i3 | Opens a second QPACK encoder or decoder stream | RFC 9204 §4.2: one of each per endpoint (`serve_qpack`) | CONNECTION_CLOSE H3_STREAM_CREATION_ERROR (0x103) | [`uni_refused::a_second_qpack_stream_of_either_kind_ends_the_connection`] |
//! | j | Sends a frame type reserved for HTTP/2 (0x02, 0x06, 0x08, 0x09) | `RESERVED_HTTP2_TYPES` (`src/h3/frame/placement.rs`) | CONNECTION_CLOSE H3_FRAME_UNEXPECTED (0x105), whatever stream it arrives on | [`fatal_frames::frame_types_reserved_for_http2_end_the_connection`] |
//! | j2 | Puts an unknown or empty frame before SETTINGS on the control stream, or announces an oversized HEADERS/PUSH_PROMISE first | RFC 9114 §6.2.1 first-frame rule: a frame type other than SETTINGS is missing settings at every length (`frame::misplaced` decides every type but SETTINGS from the header at every length) | CONNECTION_CLOSE H3_MISSING_SETTINGS (0x10a), never a 431 | `it_settings::a_frame_before_settings_ends_the_connection`, [`fatal_frames::an_oversized_frame_before_settings_is_still_missing_settings`] |
//! | j5 | Sends a frame that belongs on the control stream -- SETTINGS, GOAWAY, CANCEL_PUSH, MAX_PUSH_ID, PUSH_PROMISE -- on a request stream, declaring a length past what one frame may be, or a PUSH_PROMISE inside that length | RFC 9114 §7.2.3-§7.2.7 and §4.1, applied to the frame *type* before its length (`frame::misplaced`) | CONNECTION_CLOSE H3_FRAME_UNEXPECTED (0x105) from the frame header, never a 431 | [`type_before_length::control_stream_frames_on_a_request_stream_end_the_connection`] |
//! | j6 | Announces a HEADERS frame on a tunnel whose CONNECT has been answered, and never finishes it | RFC 9114 §4.4, decided from the frame header rather than after the payload (`frame::misplaced`) | CONNECTION_CLOSE H3_FRAME_UNEXPECTED (0x105); the announcement never reaches the budget, so tunnels cannot pin it between them | [`type_before_length::a_field_section_on_an_established_tunnel_ends_the_connection`] |
//! | j7 | Opens a request stream with a DATA frame, before any HEADERS, or announces one and sends none of it | RFC 9114 §4.1's rule about the *order* of a request's frames, decided from the frame header: a request stream is read under the request's rules only up to its HEADERS (`frame::misplaced`) | CONNECTION_CLOSE H3_FRAME_UNEXPECTED (0x105) | [`request_order::a_data_frame_before_any_headers_ends_the_connection`], [`request_order::a_data_frame_header_before_any_headers_ends_the_connection`] |
//! | j3 | Sends a second SETTINGS, or HEADERS/PUSH_PROMISE/DATA, on the control stream after SETTINGS, declaring any length | DATA, HEADERS, PUSH_PROMISE and a second SETTINGS are refused from the header at every length (`frame::misplaced`); the matching arms of `Control::accept` are defensive and unreachable | CONNECTION_CLOSE H3_FRAME_UNEXPECTED (0x105), never a 431 | [`fatal_frames::frames_the_control_stream_may_not_carry_end_the_connection`], [`fatal_frames::oversized_control_stream_frames_are_refused_by_type`] |
//! | j4 | Sends CANCEL_PUSH, or a MAX_PUSH_ID that shrinks | RFC 9114 §7.2.3/§7.2.7 (`Control::accept`) | CONNECTION_CLOSE H3_ID_ERROR (0x108) | `it_fuzz::frameseq::every_control_offence_draws_its_modelled_code` |
//! | k | References the QPACK dynamic table in a field section | `QPACK_MAX_TABLE_CAPACITY = 0` is advertised, so there is no entry to name (`src/h3/qpack.rs`) | CONNECTION_CLOSE QPACK_DECOMPRESSION_FAILED (0x200) | `it_tcp::extended_connect::a_dynamic_table_reference_closes_the_connection` |
//! | k2 | Sends encoder or decoder instructions for that table | RFC 9204 §6 (`serve_qpack`) | CONNECTION_CLOSE QPACK_ENCODER_STREAM_ERROR (0x201) / QPACK_DECODER_STREAM_ERROR (0x202) | `it_tcp::critical_streams::encoder_instructions_beyond_a_zero_table_are_refused`, `it_tcp::critical_streams::decoder_instructions_for_a_table_never_used_are_refused` |
//! | l | Sends a datagram whose Quarter Stream ID is unparseable or above 2^60-1 | RFC 9297 §2.1's two MUST-close cases (`src/datagram.rs`, `route_datagram`) | CONNECTION_CLOSE H3_DATAGRAM_ERROR (0x33) | `it_udp::an_out_of_range_quarter_stream_id_closes_the_connection`, `it_udp::a_datagram_without_a_quarter_stream_id_closes_the_connection` |
//! | l2 | Sends a datagram for a session that does not exist, or with an unknown or truncated context ID | Dropped, never a connection error (`route_datagram`, `Router::deliver`) | Nothing at all; the connection and every session on it carry on | `it_udp::datagrams_for_unknown_sessions_are_dropped`, `it_udp::unknown_context_ids_are_dropped_without_ending_the_session`, `it_udp::a_truncated_context_id_is_dropped_without_closing_the_connection` |
//! | l3 | Sends a datagram before it has sent SETTINGS, or one addressed to a live *TCP* tunnel | The same drop: the routing table is claimed by CONNECT-UDP sessions only, and receipt is not gated on the peer's SETTINGS | Nothing; the tunnel is unaffected | [`datagrams::datagrams_no_session_can_own_are_dropped`] |
//! | l4 | Floods a live CONNECT-UDP session with datagrams faster than its target drains | `INBOUND_QUEUE_DEPTH` = 64 per session (`src/h3/router.rs`); overflow is dropped, never buffered or blocked on | Packets lost, as UDP loses them; the session answers again once the flood stops | `it_udp::a_datagram_flood_at_a_live_session_is_survived` |
//! | l5 | Sends datagrams for request streams it has not opened yet, to fill the hold for early datagrams | `EARLY_DATAGRAMS` = 8 per connection, each a copy, each claimable for `EARLY_DATAGRAM_HOLD` and discarded when the hold is next used after that or when the connection ends; a full hold drops the newcomer; only an id above every claimed one is held (`Router::deliver`, D114) | Nothing; the datagrams are dropped and counted when their time ends, or when the connection ends | `h3::router` unit tests `the_hold_is_bounded_in_count_and_drops_the_newcomer`, `the_hold_is_bounded_in_time`, `any_interleaving_keeps_the_hold_bounded_and_routes_nothing_astray` |
//! | l6 | Sends CONNECT-UDP requests and never sends SETTINGS, so that each request waits for a frame that does not come | `PEER_SETTINGS_WAIT` = 333 ms from the handshake, one instant for every request of the connection, so a request after it does not wait (`PeerSettings::read`, D119) | The 2xx arrives when the bound has passed, and the session runs on capsules | `it_settings::a_session_waits_for_the_peer_settings_until_the_bound`; `h3::connection` unit tests `the_wait_ends_at_the_bound`, `a_request_after_the_bound_does_not_wait` |
//! | m | Sends a truncated, oversized or unknown capsule on a session's request stream | RFC 9297 §3 incremental decoder, `MAX_DATAGRAM_CAPSULE_VALUE` per capsule (`src/capsule.rs`) | RESET_STREAM H3_MESSAGE_ERROR (0x10e) for a capsule that stopped early or a DATAGRAM capsule with no Context ID, H3_DATAGRAM_ERROR (0x33) for one larger than the bound, nothing at all for an unknown type; the connection carries on | `it_udp::a_truncated_capsule_is_rejected`, `it_udp::a_datagram_capsule_without_a_context_id_is_a_malformed_message`, `it_udp::an_oversized_datagram_capsule_is_reset_as_a_parse_error`, `it_udp::unknown_capsule_types_are_skipped` |
//! | n | Opens more request streams than it is allowed at once | `[limits] max_streams_bidi` (`src/quic/transport.rs`) | The next one is never granted; the streams already open are untouched | [`bidi_allowance::the_bidirectional_stream_limit_caps_what_one_peer_can_open`] |
//! | n1 | Opens request streams before it has authenticated | `INITIAL_BIDI_STREAMS` = 16, a transport parameter, raised to `[limits] max_streams_bidi` by the first request that authenticates (`src/quic/transport.rs`, `Context::mark_authenticated`) | The seventeenth is never granted: no credit, so no stream, no request task and no 407 to write. A peer that authenticates gets the configured allowance in one step | `it_tcp::transport::an_unauthenticated_connection_is_held_to_the_initial_stream_allowance`, `it_tcp::transport::authenticating_raises_the_stream_allowance_to_the_configured_one` |
//! | n2 | Opens more tunnels than one connection may hold | `[limits] max_targets_per_conn`, taken before any socket is (`src/conn.rs`) | 503 with `Proxy-Status: connection_limit_reached`; other connections have their own budget | `it_policy::the_tunnel_quota_is_enforced_per_connection`, `it_policy::tcp_and_udp_tunnels_share_the_quota` |
//! | o | Opens its control stream with an unknown frame whose declared length never ends, before or after authenticating | RFC 9114 §6.2.1 first-frame rule, decided from the frame header for every type but SETTINGS (`frame::misplaced`) | CONNECTION_CLOSE H3_MISSING_SETTINGS (0x10a) at the frame header, whether or not the peer has authenticated | [`endless_first_frame::an_unfinished_unknown_first_frame_is_refused_from_its_header`] |
//! | p | Opens and resets request streams in a storm, each announcing a full-sized field section | No rate limit; what has to hold is that every charge is released when the frame dies with its stream (`FrameDecoder`'s guard, D77) | Nothing; the budget is exactly where it was afterwards | [`reset_storm::a_storm_of_reset_requests_leaves_the_budget_where_it_was`] |
//! | p2 | Floods a request stream with reserved or unknown (grease) frames before its HEADERS, each declaring no payload, so the reader skips without end | `frame::MAX_SKIPPED_FRAMES` per stream (RFC 9114 §10.5, `src/h3/frame.rs`) | RESET_STREAM + STOP_SENDING H3_EXCESSIVE_LOAD (0x107) -- a bare reset and never a 431, since no field section was ever too large; the connection carries on | [`grease_flood::a_request_stream_flooded_with_grease_is_reset`] |
//! | q | Asks for a target in private address space, or on a denied port | `[security] allow_private_networks`, `denied_ports` (`src/policy.rs`) | 403 with `Proxy-Status: destination_ip_prohibited` / `http_request_denied` | `it_policy::loopback_is_prohibited_by_default`, `it_policy::special_purpose_and_transition_addresses_are_prohibited_by_default`, `it_policy::a_denied_port_is_refused_on_both_paths` |
//! | q2 | Asks for a name the exit resolver blackholed | D49: not this proxy's refusal to make | 200, then the stream is closed at once -- indistinguishable from a target that hung up | `it_policy::a_blackholed_tcp_target_is_accepted_then_closed`, `it_policy::a_blackholed_udp_target_is_accepted_then_closed` |
//! | q3 | Points a CONNECT-UDP session at a target that never answers, and floods it | `[security] unanswered_packet_budget` (`Unanswered` in `src/tunnel/udp/budget.rs`) | Packets past the budget are dropped; the budget is lifted once the target answers | `it_policy::packets_to_a_silent_target_are_capped`, `it_policy::the_cap_is_lifted_once_the_target_answers` |
//! | q4 | Guesses with a user-id carrying a newline, a terminal escape, or 48 KB of text | `logfmt::bounded` cuts the peer's bytes to 32 and tracing escapes them, in a line that puts `remote=` first (`src/conn.rs`, `src/logfmt.rs`) | A quoted, escaped, truncated `username=` field: no forged journal line, and no log amplification -- and never the attempted password | `it_log_fields::operator_facing_fields_print_values_not_options`, `it_auth_log::a_rejected_password_is_never_logged` |
//! | r | Sends GOAWAY | RFC 9114 §5.2: a client's GOAWAY does not end the connection here; only an identifier that grows is an error | Nothing, and requests are still served; a growing identifier is CONNECTION_CLOSE H3_ID_ERROR | [`goodbyes::a_goaway_from_the_peer_does_not_end_the_connection`] |
//! | r3 | Sends GOAWAY while one of its own tunnels is carrying traffic | The same: `h3api::Connection::accept` never reports `Ok(None)`, so a GOAWAY can never be read as permission to drop the connection and the tunnels on it | Nothing; the tunnel that was already open keeps carrying bytes both ways | [`goodbyes::a_goaway_from_the_peer_leaves_a_live_tunnel_running`] |
//! | s | Delivers two requests a byte at a time, interleaved, so each stream's frame header straddles the other's bytes | `FrameDecoder`'s per-stream header carry-over and buffering charge (`src/h3/frame.rs`) | Both are answered 200 and both tunnels carry traffic: a request is a request however it was cut up | [`goodbyes::interleaved_requests_delivered_a_byte_at_a_time_are_both_served`] |
//! | s2 | Puts a trailer section on the wire *behind* its CONNECT, before the CONNECT has been answered | RFC 9114 §4.4 is judged when the frame is **read**, which is after `Stream::split` narrows the decoder to a tunnel's rules | CONNECTION_CLOSE H3_FRAME_UNEXPECTED, and the target socket is closed with it; nothing promises the 200 arrives first | `it_tcp::a_trailer_section_sent_before_the_connect_is_answered_ends_the_connection` |
//! | s3 | Half-closes a tunnel and then abandons it -- FIN plus STOP_SENDING -- against a target that never speaks | `Writer::stopped` watched beside the target read in `target_to_client` (`src/tunnel/tcp/relay.rs`, D87) | The target socket, its fd and the tunnel slot are released at once rather than at the end of the QUIC connection | `it_tcp::a_tunnel_abandoned_after_its_own_fin_frees_its_slot` |
//! | r2 | Completes the QUIC handshake and closes at once, never a stream and never a byte of HTTP/3 | Nothing to bound: the connection task ends with the connection, and the `Registration` guard gives the slot back with it (`src/quic/roster.rs`) | Nothing; the slot returns, so the next arrival finds room instead of evicting the oldest unauthenticated peer to make some | [`goodbyes::a_peer_that_closes_before_it_says_anything_frees_its_slot`] |
//!
//! # Reading the tests
//!
//! Every test here drives raw QUIC streams or the shared client and asserts what the peer observes
//! on the wire: a status, a reset code, a close code, a newly granted stream once credit returns,
//! or nothing at all. None of them reads an internal counter out of the server. Pre-authentication
//! masked-Initial gate rules (D165) and masked stream receive windows are pinned beside the
//! accept loop in `src/quic/server/tests.rs`.
//!
//! The three `#[ignore]`d tests are the same rows with the shipped defaults (`max_idle_timeout` =
//! 60s) instead of a tightened configuration, so an operator can prove the production numbers once:
//!
//! ```text
//! cargo test --test it_hostile -- --ignored
//! ```

// The package-wide default is `deny` (`Cargo.toml`); this file argues for its allow: the attack
// sizes are ones this file writes out itself.
#![allow(clippy::as_conversions)]

#[path = "../common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use bytes::BytesMut;
use common::rawstream::{
    DENIED_TARGET, FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID,
    FRAME_PUSH_PROMISE, FRAME_SETTINGS, FULL_SIZED_FRAMES_THAT_FIT, H3_CLOSED_CRITICAL_STREAM,
    H3_EXCESSIVE_LOAD, H3_FRAME_UNEXPECTED, H3_ID_ERROR, H3_MISSING_SETTINGS, H3_NO_ERROR,
    H3_REQUEST_CANCELLED, H3_STREAM_CREATION_ERROR, RESERVED_HTTP2_TYPES,
    SETTINGS_MAX_FIELD_SECTION_SIZE, STREAM_CONTROL, STREAM_PUSH, STREAM_QPACK_DECODER,
    STREAM_QPACK_ENCODER, announce_full_sized_headers, application_close, authenticate,
    authenticated_connect_headers_frame, close_reason, collect_refusals, connect_headers_frame,
    frame, grease_type, headers_frame, open_uni_stream, read_frame, settings_frame, status_of,
    status_of_response, stays_open, still_serving, varint_frame,
};
use common::{
    ALLOW_PRIVATE, DELIBERATE, H3Client, IMPATIENT, TIMEOUT, TestServer, auth_section,
    basic_credentials, client_endpoint, client_endpoint_with_transport, connect_quic,
    connect_request, echoes, finish_connect, open_tcp_tunnel, send_udp_payload, silent_peer,
    spawn_echo_target, windowless_transport,
};
use volto::datagram;
use volto::quicapi;
use volto::varint;

// ---------------------------------------------------------------------------
// The numbers this file spells out for itself
// ---------------------------------------------------------------------------
//
// The frame types, stream types and error codes are `common::rawstream`'s, transcribed from the
// RFCs there for the reason the bounds below are written out here: what a test asks the server to
// parse, holds it to answering with, or drives it one past must not be read from the server's own
// constants.

/// A reserved stream or frame type of the form 0x1f * N + 0x21 (RFC 9114 §9).
///
/// N is arbitrary: every value of it names something an endpoint must ignore or abort rather than
/// fault on. This file's N differs from the server's and the test client's only so the greases can
/// be told apart in a packet capture.
const GREASE: u64 = grease_type(7);

/// The most unidirectional streams this server lets a peer have at once.
///
/// `MAX_PEER_UNI_STREAMS` in `src/quic/transport.rs`.
const PEER_UNI_STREAMS: usize = 16;

/// The most reserved or unknown frames one request stream may make the server skip before its
/// HEADERS (`frame::MAX_SKIPPED_FRAMES` in `src/h3/frame.rs`).
const SKIPPED_FRAME_LIMIT: u32 = 4096;

/// The credentials the tests that configure authentication use.
const USER: (&str, &str) = ("user1", "s3cret");

// ---------------------------------------------------------------------------
// Scaffolding
// ---------------------------------------------------------------------------

/// A SETTINGS frame carrying one harmless setting.
///
/// Non-empty on purpose: a zero-length frame is charged nothing, and one of the tests below is
/// about what a control frame is charged. The setting is SETTINGS_MAX_FIELD_SECTION_SIZE (RFC 9114
/// §7.2.4.1), which is what a client tells a server about its own willingness to receive.
fn harmless_settings() -> Vec<u8> {
    settings_frame(&[(
        SETTINGS_MAX_FIELD_SECTION_SIZE,
        volto::h3::MAX_FIELD_SECTION_SIZE,
    )])
}

/// Opens a request stream and writes a frame header for `kind` declaring `length` bytes, without a
/// byte of the payload behind it.
///
/// The header alone is the whole of the case for the tests below: a verdict that waited for the
/// payload would never be reached, so one that arrives proves the frame was judged from its type
/// and its declared length alone.
async fn announce_frame(
    connection: &quicapi::Connection,
    kind: u64,
    length: u64,
) -> (quicapi::SendStream, quicapi::RecvStream) {
    let (mut send, recv) = connection.open_bi().await.expect("open a request stream");

    let mut announcement = BytesMut::new();
    varint::put_varint(&mut announcement, kind);
    varint::put_varint(&mut announcement, length);
    // A write that fails is the connection already gone, which is one of the answers these tests
    // wait for rather than a failure of the test.
    let _ = send.write_all(&announcement).await;

    (send, recv)
}

mod bidi_allowance;
mod control_budget;
mod datagrams;
mod endless_first_frame;
mod fatal_frames;
mod goodbyes;
mod grease_flood;
mod hardening;
mod request_order;
mod reset_storm;
mod shipped;
mod type_before_length;
mod uni_allowance;
mod uni_refused;
