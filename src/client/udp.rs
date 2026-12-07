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
//!
//! A flow needs a permit from the link, which allows [`super::MAX_UDP_FLOWS`] open flows over every
//! association together. When none is free, the association ends its own flow used longest ago and
//! gives that flow's permit to the new one. An association with no open flow drops the datagram.
//!
//! Every datagram dropped is counted by its reason, and the counts are in the association's one
//! debug line. No drop is logged on its own.

mod flow;
mod table;

use std::io::ErrorKind;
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
use super::socks5::{self, Address, Unusable};
use crate::datagram::{Count, MAX_UDP_PAYLOAD, UdpPayloadBuf};
pub(super) use flow::request_fields;
use flow::{Outcome, Reply};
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

/// Serves one `UDP ASSOCIATE` on `local`, whose request has been read.
pub(super) async fn run(mut local: TcpStream, link: Arc<Link>) {
    let bound = async {
        let socket = UdpSocket::bind(SocketAddr::new(local.local_addr()?.ip(), 0)).await?;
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
    let mut association = Association {
        socket,
        client: None,
        connected: false,
        table: Table::default(),
        flows: JoinSet::new(),
        link,
        replies,
        reply: Vec::new(),
        record: Record::default(),
    };
    association.serve(&mut local, returned).await;

    let Record {
        flows,
        sent,
        received,
        dropped,
    } = &association.record;
    debug!(
        client = %crate::logfmt::or_dash(association.client),
        flows,
        sent_datagrams = sent.datagrams,
        sent_bytes = sent.bytes,
        received_datagrams = received.datagrams,
        received_bytes = received.bytes,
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

/// A running association.
struct Association {
    socket: UdpSocket,
    /// The first address that sent a datagram.
    client: Option<SocketAddr>,
    /// Whether `socket` is connected to `client`, so that a reply is written with `send`.
    connected: bool,
    table: Table,
    /// The flow tasks, each giving back its target, its id and how it ended.
    flows: JoinSet<(Arc<Address>, u64, Outcome)>,
    link: Arc<Link>,
    /// Cloned into every flow, for its replies.
    replies: mpsc::Sender<Reply>,
    /// The datagram [`Association::give`] writes, kept so that its allocation serves every reply.
    reply: Vec<u8>,
    record: Record,
}

/// What an association carried and dropped, for its log line.
#[derive(Default)]
struct Record {
    /// Flows opened.
    flows: u64,
    /// Payloads from the SOCKS5 client handed to a flow.
    sent: Count,
    /// Payloads from the server written to the SOCKS5 client.
    received: Count,
    dropped: Dropped,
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
    /// For a new target, when the link's every flow was open and this association had none to end.
    no_slot: u64,
    /// From the server, when the write to the SOCKS5 client failed.
    unsent: u64,
}

impl Association {
    /// Carries datagrams until the TCP connection ends, then ends every flow.
    async fn serve(&mut self, local: &mut TcpStream, mut returned: mpsc::Receiver<Reply>) {
        let mut datagram = vec![0; MAX_UDP_PAYLOAD];
        let mut ignored = [0; 64];
        loop {
            tokio::select! {
                // The association ends with its TCP connection. Bytes on it mean nothing.
                read = local.read(&mut ignored) => {
                    if !matches!(read, Ok(read) if read > 0) {
                        break;
                    }
                }
                received = self.socket.recv_from(&mut datagram) => match received {
                    Ok((length, from)) => self.take(&datagram[..length], from),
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
                Some(reply) = returned.recv() => self.give(reply).await,
                Some(ended) = self.flows.join_next(), if !self.flows.is_empty() => {
                    if let Ok((target, id, outcome)) = ended {
                        self.table.ended(&target, id, outcome, Instant::now());
                    }
                }
                () = self.table.due() => self.table.expire(Instant::now()),
            }
        }
        // Each flow sees its queue close, or its next reply refused, and ends its request. A flow
        // is not aborted, because one cut off inside a capsule write would leave a half-written
        // frame on its stream.
        self.table = Table::default();
        drop(returned);
        while self.flows.join_next().await.is_some() {}
    }

    /// Takes one datagram from `from`, and hands its payload to the flow for its target.
    fn take(&mut self, datagram: &[u8], from: SocketAddr) {
        if self.client.is_none() && from.ip().is_loopback() {
            self.client = Some(from);
            self.connect(from);
        }
        if self.client != Some(from) {
            self.record.dropped.foreign += 1;
            return;
        }
        let (target, payload) = match socks5::udp_header(datagram) {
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
        match self
            .table
            .deliver(&target, UdpPayloadBuf::copy_from(payload), now)
        {
            Delivery::Queued => {}
            Delivery::Full => {
                self.record.dropped.full += 1;
                return;
            }
            Delivery::Refused => {
                self.record.dropped.refused += 1;
                return;
            }
            Delivery::NoFlow(first) => {
                if !self.open(Arc::new(target), first, now) {
                    self.record.dropped.no_slot += 1;
                    return;
                }
            }
        }
        self.record.sent.add(payload.len());
    }

    /// Connects the socket to `client`. A failure leaves it unconnected, and replies then go out
    /// with `send_to`.
    ///
    /// On macOS, a `send` on a connected socket costs about a third less CPU than a `sendto` on an
    /// unconnected one. A UDP connect sends nothing and does not block.
    fn connect(&mut self, client: SocketAddr) {
        match socket2::SockRef::from(&self.socket).connect(&client.into()) {
            Ok(()) => self.connected = true,
            Err(error) => debug!(%error, "the association's UDP socket was not connected"),
        }
    }

    /// Opens a flow to `target` with `first` in its queue, and says whether it opened.
    ///
    /// The flow takes a free permit from the link, or else the permit of this association's flow
    /// used longest ago, which ends. With neither, no flow opens.
    fn open(&mut self, target: Arc<Address>, first: UdpPayloadBuf, now: Instant) -> bool {
        let Some(permit) = self
            .link
            .udp_flow()
            .or_else(|| self.table.end_oldest_flow())
        else {
            return false;
        };
        let (queue, taken) = mpsc::channel(QUEUE);
        // A new queue has room.
        let _ = queue.try_send(first);
        let id = self.table.open(target.clone(), queue, permit, now);
        let flow = flow::run(
            self.link.clone(),
            target.clone(),
            taken,
            self.replies.clone(),
        );
        self.flows.spawn(async move { (target, id, flow.await) });
        self.record.flows += 1;
        true
    }

    /// Writes `reply` to the SOCKS5 client, behind a header that names its target.
    async fn give(&mut self, reply: Reply) {
        // A flow exists only after the client has sent.
        let Some(client) = self.client else {
            return;
        };
        self.table.used(&reply.target, Instant::now());
        self.reply.clear();
        socks5::put_udp_header(&mut self.reply, &reply.target);
        self.reply.extend_from_slice(&reply.payload);
        // On a connected socket, a reply after one the client's port refused may fail with
        // ECONNREFUSED. It is one reply not written.
        let sent = if self.connected {
            self.socket.send(&self.reply).await
        } else {
            self.socket.send_to(&self.reply, client).await
        };
        match sent {
            Ok(_) => self.record.received.add(reply.payload.len()),
            Err(_) => self.record.dropped.unsent += 1,
        }
    }
}
