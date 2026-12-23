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
pub(super) use flow::request_fields;
use flow::{Outcome, Reply};
pub(super) use permits::Permits;
use permits::{Evictions, Owner};
use table::{Delivery, Table};

/// How long a flow may carry nothing in either direction before it ends, and how long a target the
/// server answered 4xx stays refused: the server's default `limits.udp_session_timeout`.
const FLOW_TIMEOUT: Duration = Duration::from_secs(crate::config::DEFAULT_UDP_SESSION_TIMEOUT);

/// The payloads each queue of an association holds: the queue into each flow, and the one that
/// carries every flow's replies back.
///
/// A flow's queue fills while its connection is opened and its request is sent, and while a capsule
/// waits on the server's flow control. 64 holds the first flight of many QUIC handshakes at once,
/// and at most about 4 MB of payloads of the largest size, each with 9 bytes of room in front
/// ([`UdpPayloadBuf`]). A full queue drops, and the drop is counted.
const QUEUE: usize = 64;

/// The most replies written at one wake of the association: the one the channel yields and up to 7
/// more already queued. The other arms of its `select!` are served between batches.
///
/// The number is ours. On macOS 15 over loopback, the sender's CPU per 1200-byte datagram was 5317
/// ns with `send`, and with `sendmsg_x` 3870 in batches of 4, 3612 in batches of 8 and 3468 in
/// batches of 16. In a bulk download through `bauta` with this cap, the mean batch was 4.6 to 6.0.
const BATCH: usize = 8;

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
                .write_all(&socks5::reply(socks5::GENERAL_FAILURE, socks5::NO_ADDRESS))
                .await;
            return;
        }
    };
    if let Err(error) = local
        .write_all(&socks5::reply(socks5::SUCCEEDED, address))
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
                    Ok((length, from)) => self.take(&datagram[..length], from).await,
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
        while let Some(ended) = self.flows.try_join_next() {
            if let Ok((target, id, outcome)) = ended {
                self.table.ended(&target, id, outcome, Instant::now());
            }
        }
    }

    /// Takes one datagram from `from`, and hands its payload to the flow for its target.
    async fn take(&mut self, datagram: &[u8], from: SocketAddr) {
        if matches!(self.client, Peer::Unknown) && from.ip().is_loopback() {
            self.connect(from);
        }
        if self.client.address() != Some(from) {
            self.record.dropped.foreign += 1;
            return;
        }
        let (target, payload) = match socks5::udp_header_ref(datagram) {
            Ok(parsed) => parsed,
            Err(Unusable::Fragment) => {
                self.record.dropped.fragment += 1;
                return;
            }
            Err(Unusable::Malformed) => {
                self.record.dropped.malformed += 1;
                return;
            }
        };
        let now = Instant::now();
        let delivery = loop {
            match self.table.deliver(target, payload, now) {
                Delivery::Closed => {
                    self.reap_finished();
                    if !self.table.is_open(target) {
                        continue;
                    }
                    match self.flows.join_next().await {
                        Some(Ok((ended_target, id, outcome))) => {
                            self.table.ended(&ended_target, id, outcome, Instant::now());
                        }
                        Some(Err(_)) => {
                            tokio::task::yield_now().await;
                            self.reap_finished();
                            if self.table.is_open(target) {
                                self.table.remove_closed(target);
                            }
                        }
                        None => self.table.remove_closed(target),
                    }
                }
                other => break other,
            }
        };
        match delivery {
            Delivery::Queued => {}
            Delivery::Full => {
                self.record.dropped.full += 1;
                return;
            }
            Delivery::Refused => {
                self.record.dropped.refused += 1;
                return;
            }
            Delivery::NoFlow => {
                if !self.open(Arc::new(target.to_owned()), payload, now) {
                    self.record.dropped.no_slot += 1;
                    return;
                }
            }
            Delivery::Closed => unreachable!("handled in loop above"),
        }
        self.record.sent.add(payload.len());
        self.activity.touch();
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
    /// the flow used longest ago over every association, which its association then ends. With
    /// none of the three, no flow opens.
    ///
    /// Only this path, taken once per new target, locks the link's record of the flows. A datagram
    /// for a target that has a flow does not reach it.
    fn open(&mut self, target: Arc<Address>, first: &[u8], now: Instant) -> bool {
        let permits = self.link.udp_flows();
        let permit = match permits.free(&self.owner, now) {
            Some(permit) => permit,
            None => match self.table.end_oldest_flow(now) {
                Some(permit) => {
                    self.record.evicted.own += 1;
                    permit
                }
                None => match permits.take_oldest(&self.owner, now) {
                    Some(permit) => {
                        self.record.evicted.other += 1;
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
        self.record.flows += 1;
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
        self.activity.touch();
        let now = Instant::now();
        for reply in &batch {
            self.table.used(&reply.target, now);
        }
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
            self.record.writes += 1;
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
                self.record.writes += 1;
            }
            Err(_) => self.record.dropped.unsent += 1,
        }
    }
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
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use bytes::Bytes;

    use super::super::link::tests::loopback_link;
    use super::super::socks5::Host;
    use super::*;
    use crate::quicapi;

    /// How long any one step may take before the test fails rather than waits.
    const TIMEOUT: Duration = Duration::from_secs(10);

    /// Replies in a burst, more than five batches.
    const BURST: usize = 41;

    /// An association whose client is `client` and whose socket is connected to it, with the
    /// receiver of its replies. The link is never asked for a connection, so its server address is
    /// never sent to.
    async fn association(client: SocketAddr) -> (Association, mpsc::Receiver<Reply>) {
        let (_, tls) = crate::quic::tests::loopback_configs(quicapi::TransportConfig::default());
        let link = loopback_link((Ipv4Addr::LOCALHOST, 9).into(), tls);
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind a socket");
        let (replies, returned) = mpsc::channel(QUEUE);
        let (owner, _) = mpsc::unbounded_channel();
        let mut association = Association::new(
            socket,
            Arc::new(link),
            replies,
            owner,
            Arc::new(Activity::new()),
        );
        association.connect(client);
        assert!(matches!(association.client, Peer::Connected(_)));
        (association, returned)
    }

    /// [`BURST`] replies of different sizes, under targets whose headers differ in length.
    fn burst() -> Vec<Reply> {
        let targets = [
            Host::Ip(Ipv4Addr::LOCALHOST.into()),
            Host::Ip(Ipv6Addr::LOCALHOST.into()),
            Host::Name("example.test".into()),
        ]
        .map(|host| Arc::new(Address { host, port: 53 }));
        (0..BURST)
            .map(|nth| Reply {
                target: targets[nth % targets.len()].clone(),
                payload: Bytes::from(vec![u8::try_from(nth).unwrap(); nth * 37 % 1300]),
            })
            .collect()
    }

    /// The datagram the client must get for `reply`.
    fn datagram(reply: &Reply) -> Vec<u8> {
        let mut datagram = Vec::new();
        socks5::put_udp_header(&mut datagram, &reply.target);
        datagram.extend_from_slice(&reply.payload);
        datagram
    }

    /// Queues the burst, has `association` give every reply as its loop would, and returns the
    /// datagrams `client` received, with the association's count of writes.
    async fn carry(
        mut association: Association,
        mut returned: mpsc::Receiver<Reply>,
        client: &UdpSocket,
    ) -> (Vec<Vec<u8>>, u64) {
        // A batch on a socket that tokio has not yet seen writable goes one reply at a time.
        association.socket.writable().await.expect("writable");
        for reply in burst() {
            association
                .replies
                .try_send(reply)
                .expect("room in the queue");
        }
        while let Ok(first) = returned.try_recv() {
            association.give(first, &mut returned).await;
        }
        (
            receive(&association, client).await,
            association.record.writes,
        )
    }

    /// The [`BURST`] datagrams `client` receives from `association`.
    async fn receive(association: &Association, client: &UdpSocket) -> Vec<Vec<u8>> {
        let from = association.socket.local_addr().expect("an address");
        let mut received = Vec::new();
        let mut buffer = vec![0; 2048];
        while received.len() < BURST {
            let (length, sender) = tokio::time::timeout(TIMEOUT, client.recv_from(&mut buffer))
                .await
                .expect("a datagram must arrive")
                .expect("receive a datagram");
            assert_eq!(sender, from);
            received.push(buffer[..length].to_vec());
        }
        received
    }

    /// A burst of replies reaches the client whole and in order, each behind the header of its own
    /// target. On macOS every wake writes its batch of up to [`BATCH`] in one system call.
    #[tokio::test]
    async fn a_burst_of_replies_reaches_the_client_whole_and_in_order() {
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
        let (association, returned) = association(client.local_addr().expect("an address")).await;
        let (received, writes) = carry(association, returned, &client).await;
        let expected: Vec<Vec<u8>> = burst().iter().map(datagram).collect();
        assert_eq!(received, expected);
        let calls = if cfg!(target_os = "macos") {
            BURST.div_ceil(BATCH)
        } else {
            BURST
        };
        assert_eq!(writes, u64::try_from(calls).unwrap());
    }

    /// Without `sendmsg_x`, the association writes each reply with its own `send`, and the client
    /// gets the same datagrams as with it.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn without_sendmsg_x_the_client_gets_the_same_datagrams() {
        let expected: Vec<Vec<u8>> = burst().iter().map(datagram).collect();
        let batched = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
        let (association_batched, returned) =
            association(batched.local_addr().expect("an address")).await;
        let (with, with_writes) = carry(association_batched, returned, &batched).await;

        let single = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
        let (mut association_single, _) =
            association(single.local_addr().expect("an address")).await;
        for reply in &burst() {
            association_single.give_one(reply).await;
        }
        let without = receive(&association_single, &single).await;

        assert_eq!(with, expected);
        assert_eq!(without, expected);
        assert_eq!(with_writes, u64::try_from(BURST.div_ceil(BATCH)).unwrap());
        assert_eq!(
            association_single.record.writes,
            u64::try_from(BURST).unwrap()
        );
    }

    /// A flow task that panics while a sibling flow remains open returns `(target, id, Failed)`
    /// rather than a `JoinError`, releasing its permit and holding off retries without stalling
    /// `Association::take` on the sibling flow.
    #[tokio::test]
    async fn a_panicking_flow_releases_its_permit_without_stalling_a_sibling_flow() {
        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind a client");
        let client_addr = client.local_addr().expect("an address");
        let (mut association, _returned) = association(client_addr).await;
        let now = Instant::now();

        let sibling_target = Arc::new(Address {
            host: Host::Ip(Ipv4Addr::new(127, 0, 0, 2).into()),
            port: 53,
        });
        let sibling_permit = association
            .link
            .udp_flows()
            .free(&association.owner, now)
            .expect("sibling permit");
        let (sibling_tx, mut sibling_rx) = mpsc::channel(QUEUE);
        let sibling_id =
            association
                .table
                .open(sibling_target.clone(), sibling_tx, sibling_permit, now);
        association.flows.spawn(run_flow_guarded(
            sibling_target.clone(),
            sibling_id,
            async move {
                while sibling_rx.recv().await.is_some() {}
                flow::Outcome::Ended
            },
        ));

        let broken_target = Arc::new(Address {
            host: Host::Ip(Ipv4Addr::new(127, 0, 0, 3).into()),
            port: 53,
        });
        let broken_permit = association
            .link
            .udp_flows()
            .free(&association.owner, now)
            .expect("broken permit");
        let (broken_tx, broken_rx) = mpsc::channel(QUEUE);
        let broken_id =
            association
                .table
                .open(broken_target.clone(), broken_tx, broken_permit, now);
        association.flows.spawn(run_flow_guarded(
            broken_target.clone(),
            broken_id,
            async move {
                drop(broken_rx);
                panic!("simulated flow panic");
            },
        ));

        // Let the panicking task drop `broken_rx` without reaping `association.flows` yet.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        let mut frame = Vec::new();
        socks5::put_udp_header(&mut frame, &broken_target);
        frame.extend_from_slice(b"probe");

        tokio::time::timeout(
            Duration::from_secs(1),
            association.take(&frame, client_addr),
        )
        .await
        .expect("take must not stall waiting on the live sibling flow");
        assert_eq!(association.record.dropped.refused, 1);
        assert!(
            !association.table.is_open(socks5::AddressRef {
                host: socks5::HostRef::Ip(Ipv4Addr::new(127, 0, 0, 3).into()),
                port: 53,
            }),
            "panicked flow entry must transition out of Open and release its permit"
        );
        assert!(
            association.table.is_open(socks5::AddressRef {
                host: socks5::HostRef::Ip(Ipv4Addr::new(127, 0, 0, 2).into()),
                port: 53,
            }),
            "sibling flow must remain open"
        );
    }
}
