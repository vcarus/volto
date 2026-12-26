//! Pre-authentication receive budget constants, compile-time ordering assertions, and threshold
//! evaluation ([`BudgetTrip`], [`budget_trip`]).

use std::time::Duration;

#[cfg(doc)]
use super::super::transport::{
    INITIAL_BIDI_STREAMS, INITIAL_CONNECTION_RECEIVE_WINDOW, MAX_PEER_UNI_STREAMS,
};

/// What a connection may receive before a request on it authenticates, counted as the bytes of
/// its UDP datagrams, [`UNAUTHENTICATED_DATAGRAM_CHARGE`] for each of them, and
/// [`UNAUTHENTICATED_FRAME_CHARGE`] for each STREAM, CRYPTO and DATAGRAM frame among them.
///
/// What quinn keeps for a connection is a slice of a datagram routed to it, each datagram in an
/// allocation of its own (`unbatch`), with an entry for each piece of data it holds and for each
/// DATAGRAM frame it queues. quinn counts a datagram, whole, in the connection's received bytes
/// when it processes the datagram for the connection: one it cannot decrypt, one whose data it
/// holds already, and the packets coalesced behind the first. It does not count a datagram when its
/// endpoint routes it. A datagram routed to an accepted connection waits in a channel from the
/// endpoint to the connection's task, which has no bound, and is counted when that task processes
/// it; this count does not see what waits there. A datagram buffered for the attempt before the
/// accept is counted inside the accept call, on the accept loop's task. The datagram a connection
/// is accepted on is processed inside the accept too, and is not counted in its bytes. Its flow
/// control counts stream data by offset and not the datagrams and entries the data keeps alive, and
/// its DATAGRAM queue counts each frame as its length and 32 bytes, and it keeps a record of each
/// packet it sends until the peer acknowledges it. So this count, not a receive window, bounds what
/// quinn holds of what a peer that has proved nothing sent. What the rest of the process holds for
/// such a peer is bounded per connection instead, by the stream limits and the HTTP/3 caps, and
/// [`UNAUTHENTICATED_RECEIVE_TOTAL`] adds every term. A connection past this budget is closed from
/// its accept until its first request passes the credentials check (`AuthGate::over_budget`); an
/// authenticated connection is never counted. A connection can pass it by what arrives in one
/// interval of the check. What all such connections may receive together is
/// [`UNAUTHENTICATED_RECEIVE_TOTAL`].
///
/// What one connection can make quinn hold is the datagrams it received, quinn's bookkeeping for
/// the frames it holds, which the frame charge follows, and the records of the packets sent in
/// reply, which the datagram charge follows. quinn keeps at most 2048 pieces in one reassembly
/// buffer before it merges them, and a connection has at most 35 such buffers before it
/// authenticates: one per stream it may open ([`INITIAL_BIDI_STREAMS`], [`MAX_PEER_UNI_STREAMS`])
/// and one for the CRYPTO frames of each packet number space, which quinn keeps after it discards
/// the space's keys. A piece costs 96 bytes beyond its datagram, a 56-byte heap entry and the
/// 40-byte shared header of its `Bytes`. At the most a counted unit held, 0.88 bytes, a connection
/// at this budget holds at most about 8.3 MB in quinn (see [`UNAUTHENTICATED_RECEIVE_TOTAL`]), and
/// a connection whose peer has sent 1-RTT packets also holds about 0.19 MB that does not grow with
/// what it receives. Measured on quinn-proto 0.11.19 (D151, D153).
///
/// The HTTP/3 caps bound what a client can have outstanding at one moment before its first request
/// authenticates, not what it sends: what is read frees room under them, and retransmissions,
/// padded acknowledgements and path MTU probes are in none of them. When their first request
/// authenticates, clients have counted 9.6 to 33.1 KB on the dev host's loopback with a debug build
/// of the server, and a `bauta` 24.9 to 32.0 KB with a release build (D153);
/// [`UNAUTHENTICATED_RECEIVE_FLOOR`] gives each client's range. Our rule for the value: what the
/// caps admit at one moment, counted, with a fifth on top as the least margin, then rounded up to a
/// whole MiB, so the margin it leaves is the figure given last. The caps admit the handshake
/// flights, a few KB; a SETTINGS frame of at most `MAX_FIELD_SECTION_SIZE`, 64 KiB; the HEADERS of
/// the first requests within `HEADERS_BUFFER_BUDGET`, 1 MiB; stream data within
/// [`INITIAL_CONNECTION_RECEIVE_WINDOW`], 1 MiB; and HTTP Datagrams within
/// `DATAGRAM_RECEIVE_BUFFER`, 1.25 MB. That is 3,412,688 bytes. Carried in frames of about 1.2 KB,
/// each in a datagram of its own, the 2,162,688 bytes of stream data are about 1800 STREAM frames
/// and the 1.25 MB of HTTP Datagrams about 1040 DATAGRAM frames. The frame charge adds about 0.73
/// MB, the datagram charge about 2.91 MB, and the packet headers and AEAD tags of some 2840
/// datagrams about 0.09 MB: about 7.14 MB counted. 9 MiB is 1.32 times that.
pub const UNAUTHENTICATED_RECEIVE_BUDGET: u64 = 9 * 1024 * 1024;

/// What the connections of one endpoint which have not authenticated may have received together
/// before those past [`UNAUTHENTICATED_RECEIVE_FLOOR`] are closed, in the unit of
/// [`UNAUTHENTICATED_RECEIVE_BUDGET`]: bytes, [`UNAUTHENTICATED_DATAGRAM_CHARGE`] for each UDP
/// datagram, and [`UNAUTHENTICATED_FRAME_CHARGE`] for each STREAM, CRYPTO and DATAGRAM frame.
///
/// The sum is of what the receive check last read on each such connection
/// (`AuthGate::over_budget`). A connection's share leaves it when a request on the connection
/// authenticates and when the connection ends, whichever way it ends, because its `AuthGate` takes
/// the share off on both. While the sum is at or under this total, each connection has its
/// [`UNAUTHENTICATED_RECEIVE_BUDGET`]. A connection that has not authenticated and whose count is
/// past the floor is closed at a check of its own that reads the sum over this total, the close the
/// budget makes. Each connection's check reads the sum in its own interval, and every close takes
/// a share off, so the sum passing the total closes only those whose checks fall while it is still
/// over.
///
/// A connection at or under the floor is never closed by the total, so while every connection that
/// has not authenticated is at or under the floor, nothing is closed however far the sum is over
/// the total. In the worst case the sum is this total plus `max_connections` times the floor, plus
/// what arrives within one interval of the check: 48 MiB and that interval at the default
/// `max_connections` of 256. With `max_connections` = 0, which sets no cap, the second term grows
/// with the number of connections. Above 128 connections the floors alone can hold the sum over the
/// total, and then every connection that has not authenticated is held to the floor;
/// `docs/configuration.md` says what that costs a peer.
///
/// What the process holds for the connections that have not authenticated is at most the sum of
/// these terms, figures for one connection and then at the default 256. The first three are
/// measured, the fourth and fifth are bounds from the code, and the sixth is a measured ratio times
/// a count from the code:
///
/// * quinn's own state, which does not grow with what a connection receives: about 0.19 MB once
///   the peer has sent 1-RTT packets, 49 MB.
/// * The rest of a connection that completed its HTTP/3 handshake and opened no stream, its TLS
///   session and its HTTP/3 tasks and buffers among it: 49 KiB measured on the server as a whole,
///   quinn's state at that moment included, 12.3 MiB.
/// * Its streams, [`INITIAL_BIDI_STREAMS`] request streams and [`MAX_PEER_UNI_STREAMS`]
///   unidirectional ones. A request stream left idle holds about 1 KiB, its task's future 632
///   bytes. What a request becomes after it authenticates is boxed, so it is not in that future
///   (`conn::handle_request`). One whose request was refused and whose answer waits for stream
///   credit holds about 4.5 KiB, the request dropped before the wait and the write boxed. A
///   unidirectional stream holds about 1.3 KiB, a task whose future is 696 bytes. At the larger
///   figure that is about 93 KiB, 23.2 MiB. One STREAM frame on the highest stream identifier
///   opens them all, and so does a RESET_STREAM, which is not charged.
/// * Early HTTP Datagrams waiting for a session, `EARLY_DATAGRAMS` of at most 1472 bytes: about
///   11.5 KiB, 2.9 MiB.
/// * The HTTP/3 frame buffers: at most twice the stream bytes received and at most 17 frames of
///   `MAX_FIELD_SECTION_SIZE`, 1.11 MB, on one connection. Stream bytes are counted at least 1.9
///   times over, a STREAM frame of about 1444 bytes that fills a datagram of 1472 bytes, the
///   largest this endpoint takes, counting 2752, so over all connections the buffers hold at most
///   1.05 times the counted term below. The allocator rounds each buffer up: by at most 511 bytes
///   on the macOS allocator, 2.2 MB over 17 buffers on each of 256 connections, and by up to a
///   quarter on mimalloc.
/// * The counted term, the sum of the counts, without what arrives within one interval of the
///   check: at most this total plus `max_connections` times the floor, 48 MiB. The most a counted
///   unit made quinn hold is 0.88 bytes, the records of replies to RETIRE_CONNECTION_ID frames
///   ([`UNAUTHENTICATED_DATAGRAM_CHARGE`]), measured on the macOS allocator and taken for mimalloc
///   too. A piece that fills a datagram of 1025 bytes, held at a gap or as an overlapping
///   duplicate, holds 0.79 on the macOS allocator, which puts that datagram in a block of 1536
///   bytes, and 0.67 on mimalloc; pieces that fill a datagram of 1281 bytes 0.71 and 0.70, of 1472
///   bytes 0.66 and 0.65, and one-byte pieces of any kind less. So 48 MiB counted holds at most
///   about 44.3 MB in quinn. Counted in bytes alone, ten STREAM pieces in each datagram held 15.5
///   bytes for each byte, DATAGRAM frames that nothing read 19.5, and the records of replies 20.
///
/// That is at most about 189 MB on the macOS allocator and 200 MB on mimalloc, of which the terms
/// that do not grow with the count are about 89 MB. Measured on quinn-proto 0.11.19 and on a
/// release build (D151, D153).
///
/// What arrives within one interval of the check comes on top, and only measurement says how much
/// it holds: the processing rate of the server and quinn's merging of each reassembly buffer limit
/// it, and neither is a constant of ours. Measured on the loopback of the dev host: 256 connections
/// each sent at once 400 datagrams of 240 one-byte STREAM pieces at gaps, as fast as the attacker
/// could. The server processed about 21,600 such datagrams, 5.2 million frames, a second. A
/// connection's whole burst arrived before its check, a count of 25.6 MB at its close, 2.7 times
/// the budget, and quinn, which merges a reassembly buffer when it holds 2048 pieces, held one
/// connection's burst at 2.5 MB. The process's footprint peaked at 103 MB, 87 MB above that of 256
/// connections that only completed their handshake. So the sum with that burst on top is about 276
/// MB on the macOS allocator, a measured figure and not a bound.
///
/// The process holds more beside this sum. In structures it has once and not per connection: the
/// gate's hold of first flights, about 6 MiB; the ECH replay record, 34 MiB, and 42.5 MiB for the
/// moment its map grows; the set of tails of the datagram mask, about 352 KiB, only with the mask's
/// key set; quinn's token log, at most 10 MiB; and quinn's buffers for the datagrams of connection
/// attempts the accept loop has not taken, [`UNACCEPTED_BUFFER`] for one and
/// [`UNACCEPTED_BUFFER_TOTAL`] for all, 2 MiB counted by length, which with quinn's record of each
/// datagram can hold about 32 MB of heap as measured and 62 MB as computed, beside the first
/// datagram and the Initial keys of each of at most [`UNACCEPTED_CONNECTIONS`] attempts. Those last
/// only until the accept loop takes each attempt. The first four are bounds from our code and
/// quinn's, the last a bound from our limits on quinn's buffers. And per connection, outside the
/// terms above: the state of a handshake in progress, quinn's own flight of 13 to 16 KB kept until
/// the Handshake space is discarded and AWS-LC's state, which was not measured, on a connection
/// that has none of the stream and HTTP/3 terms yet, which are larger; and after a migration one
/// previous path, with a copy of its congestion controller, a small constant.
///
/// What quinn still holds of a connection that has ended is not in the sum. For one that never
/// authenticated it is gone [`UNAUTHENTICATED_CLOSING_PERIOD`] after the connection's task ended,
/// and until then its slot counts under `max_connections`.
pub const UNAUTHENTICATED_RECEIVE_TOTAL: u64 = 16 * 1024 * 1024;

/// What a connection that has not authenticated may receive whatever the other such connections
/// have received, in the unit of [`UNAUTHENTICATED_RECEIVE_BUDGET`]; see
/// [`UNAUTHENTICATED_RECEIVE_TOTAL`].
///
/// A client of ours is under it when its first request authenticates. Measured at the server at
/// that moment, on a fresh connection of a release build of `bauta` started for one request: 8525
/// to 8585 bytes in 14 to 16 datagrams with 5 STREAM and 3 CRYPTO frames, a count of 24.9 to 27.0
/// KB; with the ML-DSA chain, 10890 to 11040 bytes in 15 to 18 datagrams with 5 STREAM and 5 CRYPTO
/// frames, a count of 28.8 to 32.0 KB. On the dev host's loopback, with a debug build of the server
/// and the first request sent at the end of the handshake: `bauta` 11.2 to 12.2 KB with an ECDSA
/// pin and 16.1 to 20.5 KB with the ML-DSA pin; masque-go 11.0 to 14.4 KB, median 13.3, over 27
/// connections; aioquic 9.6 to 33.1 KB, median 12.8, over 63; and sing-box 9.7 to 14.7 KB, median
/// 11.5, over 20. Each closing line gives the count as `auth_count=`. A client sends its first
/// request in its first flight after the handshake, which its initial congestion window limits to
/// some ten datagrams (RFC 9002 §7.2), but ten datagrams can carry many charged frames, so the
/// window does not bound the count.
///
/// Why 128 KiB. The floor was 64 KiB when the count was bytes alone, about 54 datagrams of 1200
/// bytes. The two charges changed the unit, and a client that loses packets in its handshake sends
/// datagrams that each count more than a kilobyte over their bytes. RFC 9000 §14.1: "A client MUST
/// expand the payload of all UDP datagrams carrying Initial packets to at least the smallest
/// allowed maximum datagram size of 1200 bytes by adding PADDING frames to the Initial packet or by
/// coalescing the Initial packet". So an acknowledgement in the Initial space counts 2224, and 64
/// KiB is some 29 such datagrams. Our estimate for a client that keeps to the RFC, loses packets in
/// its handshake and sends 16 requests at once, from the ML-DSA count above: three probe timeouts
/// that each send two padded Initial datagrams again, 14.9 KB; two Handshake flights sent again,
/// 2.8 KB; 15 datagrams of acknowledgements, three of them padded, 19.6 KB; and 15 more requests,
/// each in a datagram of its own, 21.5 KB. That is about 91 KB, past 64 KiB. 128 KiB is 1.44 times
/// the estimate and some 59 padded datagrams. That the floor does not reach a client whose first
/// request authenticates, also while the total is exceeded, rests on these measured counts and this
/// estimate.
pub const UNAUTHENTICATED_RECEIVE_FLOOR: u64 = 128 * 1024;

/// What the receive check counts for each STREAM, CRYPTO and DATAGRAM frame a connection that has
/// not authenticated received, on top of the frame's bytes.
///
/// quinn keeps each piece of stream or CRYPTO data that arrives ahead of what has been read as a
/// slice of its datagram with an entry of its own, and each DATAGRAM frame in a queue entry of its
/// own until it is read, so what a connection holds follows the frames it received as much as the
/// bytes. A one-byte piece costs about 100 bytes of heap however small its datagram, and ten such
/// pieces fit in a datagram of about 84 bytes. A one-byte DATAGRAM frame is 3 bytes on the wire,
/// and nothing reads quinn's queue before the HTTP/3 handshake completes, which a peer can hold
/// for an idle timeout by granting no unidirectional stream: 390 such frames in each datagram held
/// 1.14 MB for 62 KB of datagrams. Counted in bytes alone, a counted byte held up to 15.5 bytes in
/// allocator blocks through STREAM pieces and 19.5 through DATAGRAM frames.
///
/// Measured on quinn-proto 0.11.19 with a counting allocator, on the macOS allocator and on
/// mimalloc, as the most a frame held beyond its own bytes in allocator blocks. A one-byte STREAM
/// piece held 78 to 121 bytes for one to sixteen pieces in each datagram. A one-byte CRYPTO piece
/// held 117 to 120 bytes when several share a datagram, and 209 to 230 when each has a datagram of
/// its own. A STREAM frame of no data that opens a stream held 153 to 226 bytes. A one-byte
/// DATAGRAM frame left in quinn's queue held 35 to 57 bytes, its queue entry and its share of a
/// queue that doubles. The figures differ by kind, and 256 covers the largest of them with one
/// constant. The charge covers what quinn holds for a frame. What the rest of the process holds for
/// a stream that a frame opens is more, and the stream limits bound it (see
/// [`UNAUTHENTICATED_RECEIVE_TOTAL`]): about 1 KiB for a request stream, and about 1.3 KiB for a
/// unidirectional one. quinn counts a frame in `frame_rx` as it decodes it, before it handles it,
/// so a frame whose data quinn holds already, or drops, is charged too.
///
/// A client sends a few such frames before its first request authenticates: `bauta` sends 8 to 10,
/// for a count of 24.9 to 27.0 KB, 28.8 to 32.0 KB with the ML-DSA chain, against
/// [`UNAUTHENTICATED_RECEIVE_FLOOR`].
pub const UNAUTHENTICATED_FRAME_CHARGE: u64 = 256;

/// What the receive check counts for each UDP datagram a connection that has not authenticated
/// received, on top of the datagram's bytes and the charge for its frames.
///
/// Our rule: a datagram received can make the server send one packet, and quinn keeps that packet's
/// record until the peer acknowledges it. A peer that never acknowledges keeps every record, and
/// the datagram need carry no frame of data: a PING draws an acknowledgement, a PATH_CHALLENGE a
/// PATH_RESPONSE, a NEW_CONNECTION_ID that retires earlier ones a RETIRE_CONNECTION_ID, a
/// RETIRE_CONNECTION_ID a NEW_CONNECTION_ID, and a datagram from a new address a PATH_CHALLENGE on
/// the new path and one on the old. So the charge is for each datagram, and it names no frame type.
///
/// quinn stops the replies in three places, and none of them is a bound by what the peer sent.
/// Packets that must be acknowledged stop at the congestion window, which about 200 padded
/// PATH_RESPONSE packets fill, but the window is a path's: a peer that sends from a new port starts
/// a path with nothing in flight. Acknowledgements alone are not held by the window, and quinn
/// keeps at most 1000 records of them after the last packet that must be acknowledged; each probe
/// timeout sends such a packet and so allows 1000 more. And quinn closes a connection whose
/// RETIRE_CONNECTION_ID frames pile up unsent. What bounds the records by what the peer sent is
/// this charge.
///
/// Measured on quinn-proto 0.11.19 with a release build on the macOS allocator, 256 connections
/// that sent datagrams after their handshake and acknowledged none, as the slope of the heap over
/// two or more counts a connection. RETIRE_CONNECTION_ID frames, seven in a datagram of 46 bytes
/// from a client that accepts eight connection IDs, each made the server issue a connection ID, and
/// the record of its reply keeps the seven NEW_CONNECTION_ID frames to send them again: 860 to 940
/// bytes of heap for each datagram. NEW_CONNECTION_ID frames that each retire the connection IDs
/// before them held 535 bytes for each datagram of 60 bytes, and quinn closed such a connection
/// itself after 1000 to 2000 of them. PING packets that each arrived out of order held 214 to 274
/// bytes for each datagram of 31 bytes; sent from a new port each, 245 bytes for each of 30.
/// PATH_CHALLENGE packets held 32 bytes for each of 35, their replies stopped by the window.
/// Counted in bytes alone, a counted byte held up to 20 bytes. 1024 is the smallest power of two
/// that keeps the worst at or under 1.5 bytes for a counted unit: 940 for 46 + 1024 is 0.88, where
/// 512 would leave 1.68. It is a constant of its own, four times the frame charge, because the
/// record of a reply costs more than quinn's entry for a piece of data. A datagram that carries
/// frames of data pays both charges. With it, 256 connections at the floor that sent
/// RETIRE_CONNECTION_ID frames held 34.9 MiB, where at 512 they held 58.9 MiB and at a count of
/// bytes and frames alone the shapes above held up to 107 MiB at a floor of 64 KiB; 256 connections
/// that only completed their handshake hold 12.7 MiB.
pub const UNAUTHENTICATED_DATAGRAM_CHARGE: u64 = 1024;

/// How long quinn may keep a connection that never authenticated after the connection's task has
/// ended, however it ended: closed by this server or by the peer, evicted, idle, or a handshake
/// that did not complete. A connection on which a request authenticated keeps quinn's own period.
///
/// quinn keeps a closed connection whole until it has drained, three probe timeouts after the
/// close. A peer makes the probe timeout as long as it likes in two ways: by acknowledging late,
/// which raises the RTT estimate, and by its own `max_ack_delay` transport parameter, which quinn
/// adds to the probe timeout and which may be up to 16383 ms. The connection's share of
/// [`UNAUTHENTICATED_RECEIVE_TOTAL`] is given up when its task ends, and its slot under
/// `max_connections` is kept as a closing slot until quinn's state of it is gone. So the server
/// ends quinn's task for the connection this long after its own task ended (`super::drivers`), and
/// a newcomer that needs the slot ends it at once (`super::roster`).
///
/// RFC 9000 §10.2: "Disposing of connection state prior to exiting the closing or draining state
/// could result in an endpoint generating a Stateless Reset unnecessarily when it receives a
/// late-arriving packet. Endpoints that have some alternative means to ensure that late-arriving
/// packets do not induce a response, such as those that are able to close the UDP socket, MAY end
/// these states earlier to allow for faster resource recovery. Servers that retain an open socket
/// for accepting new connections SHOULD NOT end the closing or draining state early." This server
/// keeps its socket open, so ending the period early is a departure from that SHOULD NOT. It is our
/// rule, and it is made for connections that never authenticated only: for those, a peer sets the
/// length of the period, and the state quinn keeps through it is outside every bound on what a peer
/// that has proved nothing can make the process hold. The harm the paragraph names, an unnecessary
/// Stateless Reset, cannot occur here, because this server sends none (`super::cid`, D106). A late
/// short-header, Handshake or 0-RTT packet of a forgotten connection is dropped without an answer.
/// A late Initial of 1200 bytes or more is a new connection attempt, and is admitted, held by the
/// gate, retried or refused as any other is, which is also what quinn does once its own period
/// ends.
///
/// 3 s is our figure. It is about the period quinn gives a connection with no RTT sample at the
/// default `initial_rtt_ms` of 333: three probe timeouts of 333 ms and four times half of it,
/// 2997 ms, and 3072 ms with the peer's default `max_ack_delay` of 25 ms, which quinn adds to every
/// probe timeout of the Data space, where a server's connection is from its first flight
/// (quinn-proto 0.11.19 `RttEstimator::new`, `pto_base` and `pto`). At the example configuration's
/// `initial_rtt_ms` of 150 quinn's period is about 1.4 s. A peer whose RTT is under about 325 ms,
/// with an RTT variation of at most half the RTT, and whose `max_ack_delay` is the default, gets
/// its whole period from quinn within it; a path with more jitter can have a longer one, which the
/// bound cuts.
pub const UNAUTHENTICATED_CLOSING_PERIOD: Duration = Duration::from_secs(3);

/// How many connection attempts quinn may hold that the accept loop has not taken yet, quinn's
/// `max_incoming`.
///
/// quinn makes an attempt of each first Initial of 1200 bytes or more that the gate passes and
/// whose header it can read, and holds it until the accept loop takes it. While this many are held,
/// quinn drops a new first Initial without sending anything (quinn-proto 0.11.19
/// `Endpoint::handle_first_packet`), so passing the limit draws no packet to an address that has
/// proved nothing (D106). `it_handshake` holds quinn to that. The client sends its first flight
/// again at its probe timeout, and the gate passes it again: its replay record admits a flight sent
/// again from the same address.
///
/// Each attempt holds its first datagram, its Initial keys and quinn's records of it, outside
/// [`UNACCEPTED_BUFFER`] and [`UNACCEPTED_BUFFER_TOTAL`]. The first datagram is at most 1472 bytes
/// because the endpoint keeps quinn's default `max_udp_payload_size` of 1472, which sizes quinn's
/// receive buffers, one datagram to a buffer. On a socket that joins datagrams the layer of
/// `quic/unbatch.rs` keeps that so: it hands quinn one datagram per buffer, cut to the buffer's
/// size. Measured on the dev host with a counting allocator: 400 attempts of one first datagram of
/// 1200 bytes each, held back from the accept loop, held 2,493 bytes of heap and 4.5 allocations
/// each. With first datagrams of 1472 bytes that is about 2.8 KB, and about 11 MB at this limit,
/// computed from the measured figure. quinn's queue of attempts keeps the capacity a burst gave it
/// after the accept loop has taken the attempts, and so do its two indexes of them: about 1.5 MB at
/// this limit for the queue, 4096 times the 376 bytes of quinn-proto's `Incoming`, computed.
///
/// The accept loop takes each attempt as soon as quinn hands it over and accepts it before it takes
/// the next, so an attempt waits only behind the ones ahead of it. On one CPU the loop accepted
/// 2,500 to 5,000 attempts a second (D154), so 4096 attempts are 0.8 to 1.6 s of accepts, about one
/// probe timeout of a client at the default initial RTT of 333 ms.
///
/// When first flights arrive faster than the loop accepts them, the attempts fill this limit, in
/// about a second when they arrive at twice the accept rate. From then on quinn drops every new
/// first Initial without an answer, an honest client's too, for as long as the flood lasts. A
/// newcomer then gets in on a try with a chance of about the accept rate over the arrival rate, and
/// once in it waits 0.8 to 1.6 s for its accept. At the connection cap, `Server::admit` answers an
/// attempt with a Retry, a refusal or an eviction, and it sees only the attempts quinn has made. So
/// while this many attempts wait, those answers become drops too, for a client that returns with a
/// Retry token as well.
///
/// quinn's default is 65,536. That many attempts hold some 65,536 first datagrams outside the two
/// buffer limits, about 25 MB of queue that stays after a burst, and the last of them waits 13 to
/// 26 s, past the resends of its client. A `max_connections` above 4096 lets the clients of a full
/// server, all connecting again at once after a restart, pass this limit; those past it send their
/// first flight again. Our own value.
pub const UNACCEPTED_CONNECTIONS: usize = 4096;

/// What quinn may hold of the datagrams that arrive for one connection attempt before the accept
/// loop takes it, in bytes, quinn's `incoming_buffer_size`.
///
/// Before the accept, quinn routes an Initial or 0-RTT packet that carries the attempt's original
/// Destination Connection ID to the attempt, and keeps the datagram until the accept hands it to
/// the connection. A datagram that would take the attempt past this, or all attempts past
/// [`UNACCEPTED_BUFFER_TOTAL`], is dropped without an answer (quinn-proto 0.11.19
/// `Endpoint::handle`), and the client sends its data again at its probe timeout, when it reaches
/// the connection. The first datagram of an attempt is not counted here.
///
/// What a client sends before the accept is the rest of its first flight. The largest ClientHello
/// libssl reads is `hello::MAX_INITIAL_FLIGHT`, 16 KiB of CRYPTO data, which takes about 15 Initial
/// datagrams of 1200 bytes. With room for that flight sent once more, 30 datagrams of at most 1472
/// bytes are 44,160 bytes. 64 KiB is the next power of two, and it is also the most the gate's hold
/// counts for one flight (`gate::HOLD_FLIGHT_BYTES`). Measured at the accept on the loopback of the
/// dev host: a `bauta` with the ML-DSA pin had buffered at most three datagrams, 3600 bytes, and
/// with an ECDSA pin none; masque-go, aioquic and sing-box at most one datagram of 1200 to 1350
/// bytes. quinn's default is 10 MiB. Our own value.
pub const UNACCEPTED_BUFFER: u64 = 64 * 1024;

/// What quinn may hold of the datagrams that arrive for all connection attempts the accept loop has
/// not taken, in bytes, quinn's `incoming_buffer_size_total`.
///
/// quinn counts a datagram here by its length, which is not what the datagram costs. Each datagram
/// buffered for an attempt also takes a record in a vector of the attempt, a
/// `DatagramConnectionEvent` of quinn-proto 0.11.19, at most 208 bytes, the size of the
/// `ConnectionEvent` that wraps it on a 64-bit target. The vector grows by doubling, so it can have
/// room for twice the records it holds.
///
/// Measured on the dev host with a counting allocator: one attempt, held back from the accept loop,
/// was sent 64 KiB of 28-byte 0-RTT datagrams, the shortest that reach an attempt whose original
/// Destination Connection ID has the 20 bytes quinn's client chooses. The heap grew by 432 bytes
/// and two allocations for each datagram, 15.4 times the bytes this limit counts: the datagram, the
/// vector's room for 4,096 records spread over 2,340, and a second allocation of 40 bytes. A second
/// 64 KiB sent to the same attempt added nothing, so [`UNACCEPTED_BUFFER`] held. At that rate 2 MiB
/// of such datagrams, 74,898 of them, hold about 32 MB of heap.
///
/// The worst case is computed and not measured. A client may choose an original Destination
/// Connection ID of 8 bytes, which makes the datagram 16 bytes, and send 2,049 of them to each of
/// 64 attempts, so that each vector has room for 4,096 records. Each datagram then holds about 472
/// bytes, about 29 times its length, and the 131,072 datagrams of 2 MiB hold about 62 MB. At 4 MiB
/// the two figures would be about 65 MB and 124 MB, and at 16 MiB about 260 MB and 495 MB.
///
/// The value is set by memory: 15 to 29 times what it counts, against a need that is small and has
/// a ceiling. The most an attempt had buffered when it was accepted, measured, was the rest of the
/// first flight of a `bauta` with the ML-DSA pin, three datagrams of 1200 bytes, 3,600 bytes
/// ([`UNACCEPTED_BUFFER`]). The most honest attempts wait at once when every client of a full
/// server connects together, as after a restart: at the default `max_connections` of 256 that is
/// 256 times 3,600 bytes, about 0.92 MB. 2 MiB is a little more than twice that. Past it, a
/// datagram is dropped without an answer as at [`UNACCEPTED_BUFFER`], and the client sends it
/// again. So a `max_connections` above about 580 lets a restart's burst of such flights pass this
/// limit, and each client whose trailing datagram is dropped waits one retransmission.
///
/// Each accept frees what its attempt had buffered, so a peer has to send to keep the limit full.
/// Spread over the [`UNACCEPTED_CONNECTIONS`] attempts, 2 MiB is 512 bytes for each, and at the
/// 2,500 to 5,000 accepts a second measured on one CPU (D154) the accepts free 1.3 to 2.6 MB a
/// second. A peer refills that with 10 to 21 Mbit/s of small datagrams, beside the first flights
/// that keep the attempts waiting. While it does, an honest client whose trailing datagram finds
/// the limit full waits one retransmission of that datagram. quinn's default of 100 MiB would take
/// about 50 times that refill. Our own value.
pub const UNACCEPTED_BUFFER_TOTAL: u64 = 2 * 1024 * 1024;

const _: () = assert!(UNACCEPTED_BUFFER <= UNACCEPTED_BUFFER_TOTAL);
const _: () = assert!(UNAUTHENTICATED_RECEIVE_FLOOR < UNAUTHENTICATED_RECEIVE_BUDGET);
const _: () = assert!(UNAUTHENTICATED_RECEIVE_BUDGET < UNAUTHENTICATED_RECEIVE_TOTAL);

/// Which unauthenticated receive budget was exceeded, if either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BudgetTrip {
    /// This connection alone exceeded [`UNAUTHENTICATED_RECEIVE_BUDGET`].
    Connection,
    /// The server-wide total exceeded [`UNAUTHENTICATED_RECEIVE_TOTAL`] while this connection is
    /// past [`UNAUTHENTICATED_RECEIVE_FLOOR`].
    Total,
}

/// Evaluates the per-connection and server-wide unauthenticated receive bounds.
pub(crate) fn budget_trip(received: u64, total: u64) -> Option<BudgetTrip> {
    if received > UNAUTHENTICATED_RECEIVE_BUDGET {
        Some(BudgetTrip::Connection)
    } else if total > UNAUTHENTICATED_RECEIVE_TOTAL && received > UNAUTHENTICATED_RECEIVE_FLOOR {
        Some(BudgetTrip::Total)
    } else {
        None
    }
}
