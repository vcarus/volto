//! One UDP association: a SOCKS5 `UDP ASSOCIATE`, carried as one CONNECT-UDP request per target.
//!
//! The association has a UDP socket on the loopback address its TCP connection arrived on, with a
//! port the system chooses, and lives as long as that TCP connection. It takes datagrams only from
//! loopback, and only from the first address that sends one; that address is the SOCKS5 client, and
//! the socket is connected to it. Each datagram names a target in its header. The first datagram
//! for a target opens a flow to it, and the server's replies come back with a header that names the
//! target as the client's datagrams did.
//!
//! * `table`: which targets have a flow, with the bound, the timeout and its timer.
//! * `flow`: one target's CONNECT-UDP request.
//! * `permits`: the flows' permits over every association.
//!
//! A flow needs a permit from the link, which allows [`super::MAX_UDP_FLOWS`] open flows over every
//! association together. When none is free, the association ends its own flow used longest ago and
//! gives that flow's permit to the new one. An association with no open flow ends the flow used
//! longest ago over every association instead, and takes its permit (`permits`).
//!
//! Every datagram dropped is counted by its reason, and the counts are in the association's one
//! debug line. No drop is logged on its own.
//!
//! The replies queued at one wake, up to [`BATCH`], are written together. On macOS a batch of two
//! or more goes out in one `sendmsg_x` (`volto_nwflow::batch`), a call Apple does not document.
//! Elsewhere, and when the call is missing or refused, each reply is written with its own `send`.

mod flow;
mod permits;
mod table;

use std::io::ErrorKind;
use std::mem;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::debug;

use super::link::Link;
use super::quiet::Activity;
use super::socks5::{self, Address, Unusable};
use crate::datagram::{Count, MAX_UDP_PAYLOAD, UdpPayloadBuf};
#[cfg(test)]
pub(crate) use flow::Outcome;
#[cfg(not(test))]
use flow::Outcome;
pub(super) use flow::{Outcome as FlowOutcome, Reply, request_fields, run as run_flow};
use permits::Evictions;
pub(super) use permits::Owner;
#[cfg(test)]
pub(crate) use permits::Permit;
#[cfg(not(test))]
pub(super) use permits::Permit;
pub(crate) use permits::Permits;
use table::Delivery;
#[cfg(not(test))]
pub(super) use table::RETRY_AFTER;
#[cfg(not(test))]
use table::Table;
#[cfg(test)]
pub(crate) use table::{RETRY_AFTER, Table, TestPermits};

/// How long a flow may carry nothing in either direction before it ends, and how long a target the
/// server answered 4xx stays refused: the server's default `limits.udp_session_timeout`.
pub(crate) const FLOW_TIMEOUT: Duration =
    Duration::from_secs(crate::config::DEFAULT_UDP_SESSION_TIMEOUT);

/// The payloads each queue of an association holds: the queue into each flow, and the one that
/// carries every flow's replies back.
///
/// A flow's queue fills while its connection is opened and its request is sent, and while a capsule
/// waits on the server's flow control. 64 holds the first flight of many QUIC handshakes at once,
/// and at most about 4 MB of payloads of the largest size, each with 9 bytes of room in front
/// ([`UdpPayloadBuf`]). A full queue drops, and the drop is counted.
pub(super) const QUEUE: usize = 64;

/// The most replies written at one wake of the association: the one the channel yields and up to 7
/// more already queued. The other arms of its `select!` are served between batches.
///
/// The number is ours. On macOS 15 over loopback, the sender's CPU per 1200-byte datagram was 5317
/// ns with `send`, and with `sendmsg_x` 3870 in batches of 4, 3612 in batches of 8 and 3468 in
/// batches of 16. In a bulk download through `bauta` with this cap, the mean batch was 4.6 to 6.0.
const BATCH: usize = 8;

/// The most uplink datagrams drained from the association's UDP socket at one wake: the one
/// `recv_from` yields and up to 31 more already ready via `try_recv_from`. The other arms of its
/// `select!` are served between batches.
const RECV_BATCH: usize = 32;

/// The least send buffer the association's socket is given: one reply of the largest size, a
/// payload of [`MAX_UDP_PAYLOAD`] behind a header that names a domain of [`socks5::MAX_DOMAIN`]
/// bytes.
///
/// macOS gives a UDP socket a send buffer of 9216 bytes by default (`net.inet.udp.maxdgram`), and
/// refuses a datagram larger than the buffer with `EMSGSIZE`, so a larger reply from the server
/// would be lost. The socket option lifts that. Linux gives a larger buffer by default, which the
/// socket keeps.
const SEND_BUFFER: usize = 3 + 1 + 1 + socks5::MAX_DOMAIN + 2 + MAX_UDP_PAYLOAD;

/// Serves one `UDP ASSOCIATE` on `local`, whose request has been read, and records each datagram
/// relayed in `activity`.
pub(super) async fn run(mut local: TcpStream, link: Arc<Link>, activity: Arc<Activity>) {
    let bound = async {
        let socket = UdpSocket::bind(SocketAddr::new(local.local_addr()?.ip(), 0)).await?;
        hold_the_largest_reply(&socket);
        let address = socket.local_addr()?;
        std::io::Result::Ok((socket, address))
    };
    let (socket, address) = match bound.await {
        Ok(bound) => bound,
        Err(error) => {
            debug!(%error, "no UDP socket could be bound for an association");
            let _ = local
                .write_all(
                    socks5::reply_buf(socks5::GENERAL_FAILURE, socks5::NO_ADDRESS).as_slice(),
                )
                .await;
            return;
        }
    };
    if let Err(error) = local
        .write_all(socks5::reply_buf(socks5::SUCCEEDED, address).as_slice())
        .await
    {
        debug!(%error, "the SOCKS5 answer could not be written");
        return;
    }

    let (replies, returned) = mpsc::channel(QUEUE);
    let (owner, evictions) = mpsc::unbounded_channel();
    let mut association = Association::new(socket, link, replies, owner, activity);
    association.serve(&mut local, returned, evictions).await;

    let Record {
        flows,
        evicted,
        sent,
        received,
        writes,
        dropped,
    } = &association.record;
    debug!(
        client = %crate::logfmt::or_dash(association.client.address()),
        flows,
        evicted_own = evicted.own,
        evicted_other = evicted.other,
        sent_datagrams = sent.datagrams,
        sent_bytes = sent.bytes,
        received_datagrams = received.datagrams,
        received_bytes = received.bytes,
        received_writes = writes,
        dropped_foreign = dropped.foreign,
        dropped_fragment = dropped.fragment,
        dropped_malformed = dropped.malformed,
        dropped_full = dropped.full,
        dropped_refused = dropped.refused,
        dropped_no_slot = dropped.no_slot,
        dropped_unsent = dropped.unsent,
        "udp association ended"
    );
}

/// Gives `socket` a send buffer of at least [`SEND_BUFFER`], and never makes it smaller.
///
/// A failure leaves the system's buffer, and only a reply larger than it is lost.
fn hold_the_largest_reply(socket: &UdpSocket) {
    let socket = socket2::SockRef::from(socket);
    if socket
        .send_buffer_size()
        .is_ok_and(|size| size >= SEND_BUFFER)
    {
        return;
    }
    if let Err(error) = socket.set_send_buffer_size(SEND_BUFFER) {
        debug!(%error, "the association's UDP socket keeps the system's send buffer");
    }
}

/// A running association.
struct Association {
    socket: UdpSocket,
    client: Peer,
    table: Table,
    /// The flow tasks, each giving back its target, its id and how it ended.
    flows: JoinSet<(Arc<Address>, u64, Outcome)>,
    link: Arc<Link>,
    /// Cloned into every flow, for its replies.
    replies: mpsc::Sender<Reply>,
    /// Cloned into the link's record of every flow, which sends the flow's key on it when another
    /// association takes the flow's permit.
    owner: Owner,
    /// The datagram [`Association::give_one`] writes, or the headers of a batch, kept so that its
    /// allocation serves every reply.
    reply: Vec<u8>,
    /// The replies of one wake, kept so that its allocation serves every wake.
    batch: Vec<Reply>,
    record: Record,
    /// Records a relay for each datagram from the client, and one for each batch of replies to it,
    /// which goes out at one moment.
    activity: Arc<Activity>,
}

/// The SOCKS5 client of an association: the first loopback address that sent a datagram.
#[derive(Clone, Copy)]
enum Peer {
    /// No datagram has come from loopback yet.
    Unknown,
    /// The socket is connected to the client, so a reply is written with `send`.
    Connected(SocketAddr),
    /// The connect failed, so a reply is written with `send_to`.
    Unconnected(SocketAddr),
}

impl Peer {
    /// The client's address, once one has sent.
    fn address(self) -> Option<SocketAddr> {
        match self {
            Self::Unknown => None,
            Self::Connected(address) | Self::Unconnected(address) => Some(address),
        }
    }
}

/// What an association carried and dropped, for its log line.
#[derive(Default)]
struct Record {
    /// Flows opened.
    flows: u64,
    evicted: Evicted,
    /// Payloads from the SOCKS5 client handed to a flow.
    sent: Count,
    /// Payloads from the server written to the SOCKS5 client.
    received: Count,
    /// System calls that wrote at least one reply to the SOCKS5 client. `received.datagrams`
    /// divided by it is the mean batch.
    writes: u64,
    dropped: Dropped,
}

/// Flows ended to give their permit to a new flow of this association, by whose they were.
#[derive(Default)]
struct Evicted {
    /// This association's own.
    own: u64,
    /// Other associations', when this one had no open flow.
    other: u64,
}

/// Datagrams dropped, by reason.
#[derive(Default)]
struct Dropped {
    /// From an address other than the association's client. Once the socket is connected to the
    /// client, the kernel refuses every other sender and those are not counted; the count holds
    /// those queued before the connect, and every one if the connect failed.
    foreign: u64,
    /// With a fragment number other than 0.
    fragment: u64,
    /// With a header that names no target.
    malformed: u64,
    /// For a flow whose queue was full.
    full: u64,
    /// For a target the server refused, or whose request failed a moment ago.
    refused: u64,
    /// For a new target, when the link's every flow was open and no flow held a permit to take.
    no_slot: u64,
    /// From the server, when the write to the SOCKS5 client failed.
    unsent: u64,
}

impl Association {
    /// An association on `socket`, which no client has sent to yet.
    fn new(
        socket: UdpSocket,
        link: Arc<Link>,
        replies: mpsc::Sender<Reply>,
        owner: Owner,
        activity: Arc<Activity>,
    ) -> Self {
        Self {
            socket,
            client: Peer::Unknown,
            table: Table::default(),
            flows: JoinSet::new(),
            link,
            replies,
            owner,
            reply: Vec::new(),
            batch: Vec::with_capacity(BATCH),
            record: Record::default(),
            activity,
        }
    }

    /// Carries datagrams until the TCP connection ends, then ends every flow. `evictions` gives the
    /// key of each flow whose permit another association took.
    async fn serve(
        &mut self,
        local: &mut TcpStream,
        mut returned: mpsc::Receiver<Reply>,
        mut evictions: Evictions,
    ) {
        let mut datagram = vec![0; MAX_UDP_PAYLOAD];
        let mut ignored = [0; 64];
        loop {
            self.reap_finished();
            while let Ok(key) = evictions.try_recv() {
                self.table.evicted(key);
            }
            tokio::select! {
                // The association ends with its TCP connection. Bytes on it mean nothing.
                read = local.read(&mut ignored) => {
                    if !matches!(read, Ok(read) if read > 0) {
                        break;
                    }
                }
                received = self.socket.recv_from(&mut datagram) => match received {
                    Ok((length, from)) => {
                        if let Err(error) = self.take_batch(&mut datagram, length, from).await {
                            debug!(%error, "the association's UDP socket failed");
                            break;
                        }
                    }
                    // A reply that the client's closed port refused comes back once as this error,
                    // and the loop goes on. Our rule is that the association ends with its TCP
                    // connection and with nothing else. RFC 1928 §6 states the first half:
                    //
                    //= https://www.rfc-editor.org/rfc/rfc1928#section-6
                    //# A UDP association terminates when the TCP connection that the UDP
                    //# ASSOCIATE request arrived on terminates.
                    Err(error) if error.kind() == ErrorKind::ConnectionRefused => {}
                    Err(error) => {
                        debug!(%error, "the association's UDP socket failed");
                        break;
                    }
                },
                Some(reply) = returned.recv() => self.give(reply, &mut returned).await,
                Some(ended) = self.flows.join_next(), if !self.flows.is_empty() => {
                    if let Ok((target, id, outcome)) = ended {
                        self.table.ended(&target, id, outcome, Instant::now());
                    }
                }
                () = self.table.due() => self.table.expire(Instant::now()),
                // The association holds a sender itself, so the channel never closes here.
                Some(key) = evictions.recv() => {
                    self.table.evicted(key);
                }
            }
        }
        // Each flow sees its queue close, or its next reply refused, and ends its request. A flow
        // is not aborted, because one cut off inside a capsule write would leave a half-written
        // frame on its stream.
        self.table = Table::default();
        drop(returned);
        while self.flows.join_next().await.is_some() {}
    }

    /// Reaps every flow task that has already finished and records its outcome.
    fn reap_finished(&mut self) {
        let mut now = None;
        while let Some(ended) = self.flows.try_join_next() {
            if let Ok((target, id, outcome)) = ended {
                let now = *now.get_or_insert_with(Instant::now);
                self.table.ended(&target, id, outcome, now);
            }
        }
    }

    /// Takes the first received datagram and drains up to [`RECV_BATCH`] - 1 additional
    /// already-ready datagrams from `self.socket` in one wake, sharing a single clock reading and
    /// one activity touch across the batch. Returns `Err` only on a fatal socket error.
    async fn take_batch(
        &mut self,
        datagram: &mut [u8],
        first_len: usize,
        first_from: SocketAddr,
    ) -> std::io::Result<()> {
        let mut now = None;
        let mut any_sent = self
            .take_at(&datagram[..first_len], first_from, &mut now)
            .await;
        for _ in 1..RECV_BATCH {
            match self.socket.try_recv_from(datagram) {
                Ok((length, from)) => {
                    any_sent |= self.take_at(&datagram[..length], from, &mut now).await;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                // Keep draining past a transient ICMP port-unreachable error per RFC 1928 §6.
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => {}
                Err(error) => {
                    if any_sent && let Some(now) = now {
                        self.activity.touch_at(now);
                    }
                    return Err(error);
                }
            }
        }
        if any_sent && let Some(now) = now {
            self.activity.touch_at(now);
        }
        Ok(())
    }

    /// Takes one datagram from `from`, and hands its payload to the flow for its target.
    #[cfg(test)]
    async fn take(&mut self, datagram: &[u8], from: SocketAddr) {
        let mut now = None;
        if self.take_at(datagram, from, &mut now).await
            && let Some(now) = now
        {
            self.activity.touch_at(now);
        }
    }

    /// Takes one datagram from `from`, lazily sampling `now` once per batch, and returns whether
    /// its payload was handed to a flow.
    async fn take_at(
        &mut self,
        datagram: &[u8],
        from: SocketAddr,
        now: &mut Option<Instant>,
    ) -> bool {
        if matches!(self.client, Peer::Unknown) && from.ip().is_loopback() {
            self.connect(from);
        }
        if self.client.address() != Some(from) {
            self.record.dropped.foreign = self.record.dropped.foreign.saturating_add(1);
            return false;
        }
        let (target, payload) = match socks5::udp_header_ref(datagram) {
            Ok(parsed) => parsed,
            Err(Unusable::Fragment) => {
                self.record.dropped.fragment = self.record.dropped.fragment.saturating_add(1);
                return false;
            }
            Err(Unusable::Malformed) => {
                self.record.dropped.malformed = self.record.dropped.malformed.saturating_add(1);
                return false;
            }
        };
        let now = *now.get_or_insert_with(Instant::now);
        let delivery = loop {
            match self.table.deliver(target, payload, now) {
                Delivery::Closed => {
                    self.reap_finished();
                    if self.table.is_open(target) {
                        // Give a just-closed flow one poll to finish so its refusal or failure
                        // outcome is recorded, without awaiting `self.flows.join_next()` and
                        // stalling the association behind a lagging or sibling task.
                        tokio::task::yield_now().await;
                        self.reap_finished();
                    }
                    if self.table.is_open(target) {
                        self.table.remove_closed(target);
                    }
                }
                other => break other,
            }
        };
        match delivery {
            Delivery::Queued => {}
            Delivery::Full => {
                self.record.dropped.full = self.record.dropped.full.saturating_add(1);
                return false;
            }
            Delivery::Refused => {
                self.record.dropped.refused = self.record.dropped.refused.saturating_add(1);
                return false;
            }
            Delivery::NoFlow => {
                if !self.open(Arc::new(target.to_owned()), payload, now) {
                    self.record.dropped.no_slot = self.record.dropped.no_slot.saturating_add(1);
                    return false;
                }
            }
            Delivery::Closed => unreachable!("handled in loop above"),
        }
        self.record.sent.add(payload.len());
        true
    }

    /// Takes `client` as the association's client, and connects the socket to it. A failure leaves
    /// it unconnected, and replies then go out with `send_to`.
    ///
    /// On macOS, a `send` on a connected socket costs about a third less CPU than a `sendto` on an
    /// unconnected one. A UDP connect sends nothing and does not block.
    fn connect(&mut self, client: SocketAddr) {
        self.client = match socket2::SockRef::from(&self.socket).connect(&client.into()) {
            Ok(()) => Peer::Connected(client),
            Err(error) => {
                debug!(%error, "the association's UDP socket was not connected");
                Peer::Unconnected(client)
            }
        };
    }

    /// Opens a flow to `target` with `first` in its queue, and says whether it opened.
    ///
    /// The flow takes a free permit from the link, or else the permit of this association's flow
    /// used longest ago, which ends. When this association has no open flow, it takes the permit of
    /// the flow used longest ago over every association, which its association then ends. With none
    /// of the three, no flow opens.
    ///
    /// Only this path, taken once per new target, locks the link's record of the flows. A datagram
    /// for a target that has a flow does not reach it.
    fn open(&mut self, target: Arc<Address>, first: &[u8], now: Instant) -> bool {
        let permits = self.link.udp_flows();
        let permit = match permits.free(&self.owner, now) {
            Some(permit) => permit,
            None => match self.table.end_oldest_flow(now) {
                Some(permit) => {
                    self.record.evicted.own = self.record.evicted.own.saturating_add(1);
                    permit
                }
                None => match permits.take_oldest(&self.owner, now) {
                    Some(permit) => {
                        self.record.evicted.other = self.record.evicted.other.saturating_add(1);
                        permit
                    }
                    None => return false,
                },
            },
        };
        let (queue, taken) = mpsc::channel(QUEUE);
        // A new queue has room.
        let _ = queue.try_send(UdpPayloadBuf::copy_from(first));
        let id = self.table.open(target.clone(), queue, permit, now);
        let flow = flow::run(
            self.link.clone(),
            target.clone(),
            taken,
            self.replies.clone(),
        );
        self.flows.spawn(run_flow_guarded(target, id, flow));
        self.record.flows = self.record.flows.saturating_add(1);
        true
    }

    /// Writes `first`, and up to [`BATCH`] - 1 replies queued behind it, to the SOCKS5 client in
    /// the order they came, each behind a header that names its target.
    async fn give(&mut self, first: Reply, returned: &mut mpsc::Receiver<Reply>) {
        let mut batch = mem::take(&mut self.batch);
        batch.push(first);
        while batch.len() < BATCH {
            let Ok(reply) = returned.try_recv() else {
                break;
            };
            batch.push(reply);
        }
        let now = Instant::now();
        self.activity.touch_at(now);
        touch_batch_targets(&batch, |target| self.table.used(target, now));
        #[cfg(target_os = "macos")]
        let written = self.give_batch(&batch);
        #[cfg(not(target_os = "macos"))]
        let written = 0;
        for reply in &batch[written..] {
            self.give_one(reply).await;
        }
        batch.clear();
        self.batch = batch;
    }

    /// Writes the first replies of `batch` with one `sendmsg_x`, and returns how many it wrote.
    ///
    /// Only on a connected socket, for two replies or more, and while the call is usable. Each
    /// reply is two parts, its header from `reply` and its payload where it is, so no payload is
    /// copied. The replies the call did not write, for any reason, are left to
    /// [`Association::give_one`], whose result counts each. So a call that fails, as with the
    /// `ECONNREFUSED` left by a reply the client's port refused, leaves every reply to that path.
    #[cfg(target_os = "macos")]
    fn give_batch(&mut self, batch: &[Reply]) -> usize {
        use std::io::IoSlice;

        let connected = matches!(self.client, Peer::Connected(_));
        if !(connected && batch.len() > 1 && volto_nwflow::batch::usable()) {
            return 0;
        }
        self.reply.clear();
        let mut ends = [0; BATCH];
        for (end, reply) in ends.iter_mut().zip(batch) {
            socks5::put_udp_header(&mut self.reply, &reply.target);
            *end = self.reply.len();
        }
        let mut datagrams = [[IoSlice::new(&[]); 2]; BATCH];
        let mut start = 0;
        for ((datagram, reply), &end) in datagrams.iter_mut().zip(batch).zip(&ends) {
            *datagram = [
                IoSlice::new(&self.reply[start..end]),
                IoSlice::new(&reply.payload),
            ];
            start = end;
        }
        let datagrams = &datagrams[..batch.len()];
        let written = self
            .socket
            .try_io(tokio::io::Interest::WRITABLE, || {
                volto_nwflow::batch::send(std::os::fd::AsFd::as_fd(&self.socket), datagrams)
            })
            .map_or(0, |taken| taken.min(batch.len()));
        if written > 0 {
            self.record.writes = self.record.writes.saturating_add(1);
        }
        for reply in &batch[..written] {
            self.record.received.add(reply.payload.len());
        }
        written
    }

    /// Writes `reply` to the SOCKS5 client with one system call, behind a header that names its
    /// target.
    async fn give_one(&mut self, reply: &Reply) {
        self.reply.clear();
        socks5::put_udp_header(&mut self.reply, &reply.target);
        self.reply.extend_from_slice(&reply.payload);
        // On a connected socket, a reply after one the client's port refused may fail with
        // ECONNREFUSED. It is one reply not written.
        let sent = match self.client {
            Peer::Connected(_) => self.socket.send(&self.reply).await,
            Peer::Unconnected(client) => self.socket.send_to(&self.reply, client).await,
            // A flow opens only after the client has sent, so no reply finds the client unknown.
            Peer::Unknown => return,
        };
        match sent {
            Ok(_) => {
                self.record.received.add(reply.payload.len());
                self.record.writes = self.record.writes.saturating_add(1);
            }
            Err(_) => {
                self.record.dropped.unsent = self.record.dropped.unsent.saturating_add(1);
            }
        }
    }
}

/// Calls `touch` once per run of consecutive replies that share the same `Arc<Address>` pointer,
/// skipping repeated `HashMap` lookups and atomic `Permit::touch` stores on single-flow bulk
/// bursts while still touching every distinct target in mixed batches.
fn touch_batch_targets(batch: &[Reply], mut touch: impl FnMut(&Address)) -> usize {
    let mut last_target: Option<&Arc<Address>> = None;
    let mut touched = 0usize;
    for reply in batch {
        if last_target.is_some_and(|prev| Arc::ptr_eq(prev, &reply.target)) {
            continue;
        }
        touch(&reply.target);
        last_target = Some(&reply.target);
        touched = touched.saturating_add(1);
    }
    touched
}

/// Polls `flow`, catching any panic so `Association::flows` always receives `(target, id, Outcome)`
/// and cleans up the flow's table entry and permit even when sibling flows remain active.
async fn run_flow_guarded<F>(
    target: Arc<Address>,
    id: u64,
    flow: F,
) -> (Arc<Address>, u64, flow::Outcome)
where
    F: std::future::Future<Output = flow::Outcome>,
{
    let mut flow = std::pin::pin!(flow);
    let outcome = std::future::poll_fn(|cx| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| flow.as_mut().poll(cx))) {
            Ok(std::task::Poll::Ready(outcome)) => std::task::Poll::Ready(outcome),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(_) => std::task::Poll::Ready(flow::Outcome::Failed),
        }
    })
    .await;
    (target, id, outcome)
}

#[cfg(test)]
mod tests;
