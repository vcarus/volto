//! `AsyncUdpSocket` wrapper that prepends and strips SOCKS5 UDP relay headers (RFC 1928 section 6).

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use super::super::socks5::{MAX_UDP_HEADER, udp_header_ref};
use crate::quicapi::udp::{BATCH_SIZE, RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// Reusable scratch buffer for outgoing SOCKS5-encapsulated datagrams; lock is held only to take
/// and return the `Vec`, never across `try_send`.
#[derive(Default)]
struct Spare(Mutex<Vec<u8>>);

impl Spare {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn put(&self, buf: Vec<u8>) {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if buf.capacity() > kept.capacity() {
            *kept = buf;
        }
    }
}

/// Reusable receive scratch sized for the caller's payload buffer plus [`MAX_UDP_HEADER`], so a
/// full-size packet behind a SOCKS5 UDP header is never truncated before the header is stripped.
struct RecvScratch {
    buffers: Vec<u8>,
    metas: [RecvMeta; BATCH_SIZE],
}

impl Default for RecvScratch {
    fn default() -> Self {
        Self {
            buffers: Vec::new(),
            metas: [RecvMeta::default(); BATCH_SIZE],
        }
    }
}

/// `AsyncUdpSocket` over one SOCKS5 `UDP ASSOCIATE` relay port.
pub(super) struct Socks5Socket {
    pub(super) inner: Arc<dyn AsyncUdpSocket>,
    relay_addr: SocketAddr,
    quinn_peer: SocketAddr,
    header: Arc<[u8]>,
    spare: Spare,
    recv: Mutex<RecvScratch>,
}

impl Socks5Socket {
    pub(super) fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        relay_addr: SocketAddr,
        quinn_peer: SocketAddr,
        header: Arc<[u8]>,
    ) -> Self {
        let inner = crate::quic::unbatched(inner);
        debug_assert_eq!(
            inner.max_receive_segments(),
            1,
            "Socks5Socket expects one datagram per receive buffer"
        );
        Self {
            inner,
            relay_addr,
            quinn_peer,
            header,
            spare: Spare::default(),
            recv: Mutex::default(),
        }
    }
}

impl fmt::Debug for Socks5Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Socket")
            .field("relay_addr", &self.relay_addr)
            .field("quinn_peer", &self.quinn_peer)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Socks5Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut buf = self.spare.take();
        buf.clear();
        let segment_size = if transmit.contents.is_empty() {
            buf.extend_from_slice(&self.header);
            None
        } else {
            let seg = transmit
                .segment_size
                .unwrap_or(transmit.contents.len())
                .max(1);
            let count = transmit.contents.len().div_ceil(seg);
            buf.reserve(transmit.contents.len() + count * self.header.len());
            for chunk in transmit.contents.chunks(seg) {
                buf.extend_from_slice(&self.header);
                buf.extend_from_slice(chunk);
            }
            transmit.segment_size.map(|size| size + self.header.len())
        };
        let sent = self.inner.try_send(&Transmit {
            destination: self.relay_addr,
            ecn: transmit.ecn,
            contents: &buf,
            segment_size,
            src_ip: None,
        });
        self.spare.put(buf);
        sent
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let room = bufs.len().min(metas.len()).min(BATCH_SIZE);
        if room == 0 {
            return Poll::Ready(Ok(0));
        }
        let caller_slot = bufs[..room].iter().map(|buf| buf.len()).max().unwrap_or(0);
        let slot = (caller_slot + MAX_UDP_HEADER).max(1);
        let mut scratch = self.recv.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let RecvScratch {
                buffers,
                metas: raw_metas,
            } = &mut *scratch;
            if buffers.len() < slot * room {
                buffers.resize(slot * BATCH_SIZE, 0);
            }
            let count = {
                let mut chunks = buffers[..slot * room].chunks_mut(slot);
                let mut slices: [IoSliceMut<'_>; BATCH_SIZE] = std::array::from_fn(|idx| {
                    if idx < room {
                        IoSliceMut::new(chunks.next().unwrap_or_default())
                    } else {
                        IoSliceMut::new(&mut [])
                    }
                });
                std::task::ready!(self.inner.poll_recv(
                    cx,
                    &mut slices[..room],
                    &mut raw_metas[..room],
                ))?
                .min(room)
            };
            if count == 0 {
                return Poll::Ready(Ok(0));
            }
            let mut handed = 0;
            for (idx, &raw_meta) in raw_metas[..count].iter().enumerate() {
                if raw_meta.addr != self.relay_addr {
                    continue;
                }
                let start = idx * slot;
                let datagram = &buffers[start..start + raw_meta.len.min(slot)];
                let Ok((_, payload)) = udp_header_ref(datagram) else {
                    continue;
                };
                let len = payload.len().min(bufs[handed].len());
                bufs[handed][..len].copy_from_slice(&payload[..len]);
                metas[handed] = RecvMeta {
                    addr: self.quinn_peer,
                    len,
                    stride: len,
                    ecn: raw_meta.ecn,
                    dst_ip: None,
                };
                handed += 1;
            }
            if handed > 0 {
                return Poll::Ready(Ok(handed));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
