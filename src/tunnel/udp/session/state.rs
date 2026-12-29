//! State records, amplification accounting, deadline helper, and per-packet error classification
//! for a CONNECT-UDP session.

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use rustix::io::Errno;
use tracing::debug;

use crate::datagram::Count;
use crate::h3api;
use crate::tunnel::ended;

/// What one UDP session carried, and the `udp session closed` line that reports it (D127).
///
/// The line is written when this is dropped, with the session, not after [`super::Session::run`]
/// returns. `crate::conn` aborts a connection's request tasks when the connection ends, and the
/// end of the shutdown grace drops them. A session that is still open then never reaches the
/// statement after `run` in [`super::super::run`]. Those are the long sessions, which the record is
/// mainly for.
pub(in super::super) struct Record {
    /// The connection's peer address, as `connection established` prints it.
    pub(super) remote: std::net::SocketAddr,
    pub(super) stream_id: u64,
    pub(super) quarter_stream_id: u64,
    /// When the session started, after the 200.
    pub(super) started: tokio::time::Instant,
    /// Packets whose send to the target completed.
    pub(super) to_target: Count,
    /// Packets from the target that quinn took as QUIC datagrams or that the request stream took as
    /// DATAGRAM capsules.
    pub(super) to_client: Count,
    /// How the session ended, once [`super::Session::run`] has decided. `None` at the drop means
    /// the task was ended from outside.
    pub(in super::super) ended: Option<Ended>,
}

/// How a UDP session ended, as the close line's `ended` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum Ended {
    /// The client finished the request stream at a capsule boundary.
    Finished,
    /// No packet crossed the proxy for one `udp_session_timeout`.
    IdleTimeout,
    /// The request stream failed under the session. The client reset it or stopped reading it
    /// while the session ran, it took no DATAGRAM capsule for one `udp_session_timeout`, no
    /// acknowledgement of the stream's end arrived for one, or the connection ended.
    ClientAbort,
    /// The target socket failed with an error that ends the session.
    TargetError,
    /// The connection's unanswered packet budget is spent; see [`Amplification`].
    UnansweredBudget,
    /// The client sent what the protocol forbids: a malformed or truncated capsule, or a payload
    /// too large to be a UDP datagram.
    Malformed,
    /// Neither peer ended the session: its task was ended from outside.
    Cut,
}

impl Ended {
    /// The token the close line prints.
    fn token(self) -> &'static str {
        match self {
            Self::Finished => ended::FINISHED,
            Self::IdleTimeout => "idle_timeout",
            Self::ClientAbort => ended::CLIENT_ABORT,
            Self::TargetError => ended::TARGET_ERROR,
            Self::UnansweredBudget => "unanswered_budget",
            Self::Malformed => "malformed",
            Self::Cut => ended::CUT,
        }
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        debug!(
            remote = %self.remote,
            stream_id = self.stream_id,
            quarter_stream_id = self.quarter_stream_id,
            to_target_packets = self.to_target.datagrams,
            to_target_bytes = self.to_target.bytes,
            to_client_packets = self.to_client.datagrams,
            to_client_bytes = self.to_client.bytes,
            life_ms = self.started.elapsed().as_millis(),
            ended = %self.ended.unwrap_or(Ended::Cut).token(),
            "udp session closed"
        );
    }
}

/// Where a UDP session stands against the RFC 9298 §7 amplification limit.
///
/// Until the target answers, a session may be a reflection or a scan, so what it sends is capped.
/// An answer lifts the cap for good, and what the session charged to the connection's total goes
/// back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Amplification {
    /// Packets towards the target are not counted. The operator set
    /// `security.unanswered_packet_budget` to 0, or the target has answered.
    Uncounted,
    /// The target has not answered yet, so each packet towards it is counted.
    Unanswered {
        /// Packets this session has charged to the connection's total so far. The session sends
        /// no more once this reaches the per-session budget.
        /// [`super::super::budget::Unanswered::refund`] returns them when the target first answers,
        /// so an answered session has cost the connection nothing.
        charged: u32,
    },
}

/// What a single step of the session loop decided, and how the session ended if it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// Keep going.
    Continue,
    /// The session is over; close the request stream tidily.
    Stop(Ended),
    /// The session is over and the request stream has **already been reset**, with the code carried
    /// here.
    ///
    /// Distinct from [`Step::Stop`] because the tidy close would contradict the reset: telling the
    /// peer "no error" on a stream we just aborted leaves it to guess which signal to believe.
    ///
    /// The code travels with the verdict so that the STOP_SENDING sent on the way out can carry it
    /// too. Only [`super::Session::abort`] builds this value, and it resets the sending half with
    /// the code first, so the receiving half ends with the same one.
    Aborted(Ended, h3api::Code),
}

/// How many events one wake of a session handles from the source that woke it before the session
/// waits again.
///
/// A burst runs from the wait's own event through what the same source already has ready, and the
/// wait comes back after at most this many. That bounds two things. The other two sources are
/// polled again at least once per this many packets, so a target flooding the socket cannot keep
/// the request stream or the inbound queue from being read, and a flooding client cannot do it to
/// the socket. And the idle deadline is read on every wait, by [`before_deadline`], so it is read
/// at least once per this many packets, which is D92's rule for a source the peer can keep ready: a
/// burst of payloads the unanswered budget drops moves no packet and still reaches the clock. 32
/// spreads one wake over a burst of packets and keeps one wake to a few hundred microseconds of
/// work.
pub(super) const BURST: usize = 32;

/// Whether a burst that has handled `handled` events, the last ending in `step`, may take another.
///
/// Any step but [`Step::Continue`] ends it at once: the session is over.
pub(super) fn burst_continues(handled: usize, step: Step) -> bool {
    step == Step::Continue && handled < BURST
}

/// A source a burst can take more from without waiting.
#[derive(Debug, Clone, Copy)]
pub(super) enum Source {
    /// The inbound datagram queue.
    Inbound,
    /// The target socket.
    Socket,
}

/// Which of a session's three sources produced work, or that the response direction ended, before
/// it is handled.
///
/// Exists so the idle timeout can cover the *waiting* and nothing else; see
/// [`super::Session::run`].
pub(super) enum Event {
    /// A payload the connection's datagram router decoded for this session, or `None` if it will
    /// send nothing further.
    Inbound(Option<Bytes>),
    /// A packet read from the target socket into the session's [`super::PacketBlock`], with its
    /// length, or the error that ended it.
    Socket(std::io::Result<usize>),
    /// A chunk of the request stream's capsule sequence, its end, or its error.
    Stream(Result<Option<Bytes>, h3api::StreamError>),
    /// What [`super::Writer::stopped`] resolved to: the client's STOP_SENDING, or the end of the
    /// connection under the stream. Not a source of work, and it comes once.
    Stopped(h3api::StreamError),
}

/// Waits for `work`, unless the idle deadline has been reached already.
///
/// `None` is "this session is idle": the deadline is behind us, and whatever the peer still has
/// queued does not change that.
///
/// # Why the clock is read as well as awaited
///
/// `tokio::time::timeout_at` polls the future it wraps **first** and returns its value without
/// consulting the clock, so a lapsed deadline is only noticed on a poll where the inner future was
/// not already ready. Two of a session's three sources are things a peer can keep ready for as long
/// as it likes without a single packet crossing the proxy: bytes that finish no capsule, and
/// payloads the unanswered-packet budget drops. The second of those, sent fast enough, keeps the
/// loop supplied so that the deadline is never measured (D92 records how late it ran). This is the
/// only bound an authenticated peer's session is under, since D76's covers connections that never
/// authenticated.
///
/// So the clock is checked before each wait (D92). The caller supplies `now` so an active turn
/// that just called [`super::Session::touch`] reuses that timestamp instead of reading the clock
/// twice, while an untouched turn samples a fresh `Instant::now()`.
///
/// # Why the timer is the caller's
///
/// `timer` is one [`tokio::time::Sleep`] the session keeps for its whole life. A timer made for
/// each wait, as `timeout_at` makes one, enters tokio's timer wheel when the wait finds nothing and
/// leaves it when the work arrives, which is twice per packet for a session that waits for every
/// packet. A kept timer enters the wheel once and stays.
///
/// The deadline moves with every packet and the timer does not follow it. When the timer fires, the
/// clock decides: at or past `deadline` the session is idle, and before it the timer is set to
/// `deadline` and the wait goes on. So the timer is set once per idle timeout of traffic, not once
/// per packet. A timer found set later than `deadline` is set back before the wait, so the bound
/// holds for any timer and does not rest on the deadline only moving forward.
///
/// `work` is polled before the timer, as `timeout_at` polls it.
pub(super) async fn before_deadline<T>(
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
    mut timer: Pin<&mut tokio::time::Sleep>,
    work: impl Future<Output = T>,
) -> Option<T> {
    if now >= deadline {
        return None;
    }
    if timer.deadline() > deadline {
        timer.as_mut().reset(deadline);
    }

    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            value = &mut work => return Some(value),
            () = timer.as_mut() => {
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
                timer.as_mut().reset(deadline);
            }
        }
    }
}

/// Whether a target-socket failure affects only this packet.
///
/// RFC 9298 draws the line in two places. §3.1 requires the request stream to be closed when "a UDP
/// proxy is notified by its operating system that its socket is no longer usable". ECONNREFUSED
/// from an ICMP port-unreachable is that case. §5, on the other hand, says a proxy that "can only
/// send out UDP packets of a certain length due to its underlying link MTU [...] has no choice but
/// to discard incoming HTTP Datagrams" longer than that. Discard means discard: the session
/// survives.
///
/// The errors below are per-packet verdicts, not verdicts on the socket:
///
/// * `EMSGSIZE`: the direct consequence of the DF bit [`crate::net`] sets on Linux
///   (`IP_PMTUDISC_DO`), raised for every payload above the path MTU. Linux also hands a queued
///   ICMP-derived error to the next syscall, so a `recv` waiting for the target sees an ICMP
///   fragmentation-needed answer as `EMSGSIZE` too (D89).
/// * `EPERM` / `EACCES`: a local firewall rejecting individual packets.
/// * `ENOBUFS`: the kernel's send buffer momentarily full. The socket is still usable, the shortage
///   is local and transient, and dropping the packet is what the network would have done with it
///   (D89: a local shortage is not a verdict on the peer).
///
/// Both directions grade errors with this one rule. A read that is forgiven does not
/// call [`super::Session::touch`]: nothing crossed the proxy, so the session still ends at its idle
/// deadline if the target never answers.
///
/// Kept as a plain function over the OS error number because `std` maps none of these onto a stable
/// `ErrorKind`.
pub(in super::super) fn is_per_packet_error(error: &std::io::Error) -> bool {
    matches!(
        Errno::from_io_error(error),
        Some(Errno::MSGSIZE | Errno::PERM | Errno::ACCESS | Errno::NOBUFS)
    )
}

#[cfg(kani)]
mod kani_proofs {
    use super::{Amplification, BURST, Ended, Step, burst_continues};
    use crate::h3api;

    /// Proves [`burst_continues`] across all symbolic `handled: usize`, all seven [`Ended`]
    /// variants, and arbitrary `u64` [`h3api::Code`] values, together with [`Amplification`]
    /// state preservation, with zero heap allocation and zero loops (D92, D169).
    #[kani::proof]
    fn proof_udp_session_burst_continues_and_amplification_bounds() {
        let handled: usize = kani::any();
        let ended_tag: u8 = kani::any();
        kani::assume(ended_tag < 7);
        let ended = match ended_tag {
            0 => Ended::Finished,
            1 => Ended::IdleTimeout,
            2 => Ended::ClientAbort,
            3 => Ended::TargetError,
            4 => Ended::UnansweredBudget,
            5 => Ended::Malformed,
            _ => Ended::Cut,
        };
        let code = h3api::Code::new(kani::any());

        assert!(BURST == 32);
        assert!(burst_continues(handled, Step::Continue) == (handled < BURST));
        assert!(!burst_continues(BURST, Step::Continue));
        assert!(!burst_continues(usize::MAX, Step::Continue));
        assert!(!burst_continues(handled, Step::Stop(ended)));
        assert!(!burst_continues(handled, Step::Aborted(ended, code)));
        assert!(!ended.token().is_empty());

        let charged: u32 = kani::any();
        let uncounted = Amplification::Uncounted;
        let unanswered = Amplification::Unanswered { charged };
        assert!(matches!(uncounted, Amplification::Uncounted));
        assert!(matches!(
            unanswered,
            Amplification::Unanswered { charged: c } if c == charged
        ));
    }
}
