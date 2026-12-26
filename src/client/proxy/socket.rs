//! `AsyncUdpSocket` wrapper that prepends and strips SOCKS5 UDP relay headers (RFC 1928 section 6).

use std::cell::RefCell;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use super::super::socks5::{MAX_UDP_HEADER, udp_header_ref};
use crate::quicapi::udp::{BATCH_SIZE, RecvMeta, Transmit};
use crate::quicapi::{AsyncUdpSocket, UdpPoller};

/// Maximum scratch buffer capacity retained per thread after a SOCKS5-framed `try_send`. Larger
/// buffers (e.g. from unusually large GSO batches) are dropped after the call so idle worker
/// threads do not pin unbounded memory.
pub(super) const MAX_RETAINED_PROXY_SEND_BUF: usize = 256 * 1024;

thread_local! {
    /// Per-thread scratch buffer reused across [`Socks5Socket::try_send`] calls so concurrent
    /// worker threads do not contend on a shared mutex.
    static PROXY_SEND_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Takes this thread's reusable send scratch buffer without holding the `RefCell` borrow across
/// `inner.try_send`, preventing re-entrancy panics and thread-local teardown `AccessError`s.
fn take_send_buf() -> Vec<u8> {
    PROXY_SEND_BUF
        .try_with(|cell| {
            cell.try_borrow_mut()
                .map(|mut slot| std::mem::take(&mut *slot))
                .unwrap_or_default()
        })
        .unwrap_or_default()
}

/// Returns `buf` to this thread's send scratch slot if it fits within
/// [`MAX_RETAINED_PROXY_SEND_BUF`] and beats any buffer installed while it was checked out.
fn put_send_buf(mut buf: Vec<u8>) {
    if buf.capacity() > MAX_RETAINED_PROXY_SEND_BUF {
        return;
    }
    buf.clear();
    let _ = PROXY_SEND_BUF.try_with(|cell| {
        let replaced = cell.try_borrow_mut().ok().and_then(|mut slot| {
            (buf.capacity() > slot.capacity()).then(|| std::mem::replace(&mut *slot, buf))
        });
        drop(replaced);
    });
}

/// RAII guard that checks out [`PROXY_SEND_BUF`] via [`take_send_buf`] and restores or drops it
/// via [`put_send_buf`] on normal return or unwind.
struct SendBufGuard(Vec<u8>);

impl SendBufGuard {
    fn take() -> Self {
        Self(take_send_buf())
    }
}

impl Drop for SendBufGuard {
    fn drop(&mut self) {
        put_send_buf(std::mem::take(&mut self.0));
    }
}

#[cfg(test)]
pub(super) fn send_buf_stats() -> (usize, usize) {
    PROXY_SEND_BUF.with(|cell| {
        let slot = cell.borrow();
        (slot.len(), slot.capacity())
    })
}

#[cfg(test)]
pub(super) fn clear_send_buf() {
    PROXY_SEND_BUF.with(|cell| {
        *cell.borrow_mut() = Vec::new();
    });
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
        let mut guard = SendBufGuard::take();
        let buf = &mut guard.0;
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
            buf.reserve(
                transmit
                    .contents
                    .len()
                    .saturating_add(count.saturating_mul(self.header.len())),
            );
            for chunk in transmit.contents.chunks(seg) {
                buf.extend_from_slice(&self.header);
                buf.extend_from_slice(chunk);
            }
            transmit
                .segment_size
                .map(|size| size.saturating_add(self.header.len()))
        };
        self.inner.try_send(&Transmit {
            destination: self.relay_addr,
            ecn: transmit.ecn,
            contents: buf,
            segment_size,
            src_ip: None,
        })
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
        let slot = caller_slot.saturating_add(MAX_UDP_HEADER).max(1);
        let mut scratch = self.recv.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let RecvScratch {
                buffers,
                metas: raw_metas,
            } = &mut *scratch;
            let needed = slot.saturating_mul(room);
            if buffers.len() < needed {
                buffers.resize(slot.saturating_mul(BATCH_SIZE), 0);
            }
            let count = {
                let mut chunks = buffers[..needed].chunks_mut(slot);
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
                let start = idx.saturating_mul(slot);
                let end = start.saturating_add(raw_meta.len.min(slot));
                let datagram = &buffers[start..end];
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct DummyPoller;

    impl UdpPoller for DummyPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Debug)]
    struct PanickingSocket;

    impl AsyncUdpSocket for PanickingSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(DummyPoller)
        }

        fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
            panic!("injected inner try_send panic");
        }

        fn poll_recv(
            &self,
            _cx: &mut Context,
            _bufs: &mut [IoSliceMut<'_>],
            _metas: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().expect("loopback addr"))
        }

        fn max_transmit_segments(&self) -> usize {
            1
        }

        fn max_receive_segments(&self) -> usize {
            1
        }
    }

    #[test]
    fn try_send_restores_scratch_buffer_across_unwind() {
        clear_send_buf();
        assert_eq!(send_buf_stats(), (0, 0));

        let relay_addr: SocketAddr = "127.0.0.1:1080".parse().expect("relay addr");
        let quinn_peer: SocketAddr = "127.0.0.1:443".parse().expect("peer addr");
        let header: Arc<[u8]> = Arc::from([0u8, 0, 0, 1, 127, 0, 0, 1, 1, 0xbb]);
        let socket = Socks5Socket::new(
            Arc::new(PanickingSocket),
            relay_addr,
            quinn_peer,
            header.clone(),
        );
        let payload = vec![0xab; 1200];

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = socket.try_send(&Transmit {
                destination: quinn_peer,
                ecn: None,
                contents: &payload,
                segment_size: None,
                src_ip: None,
            });
        }));
        assert!(unwound.is_err(), "inner try_send panic must unwind");

        let (len, cap) = send_buf_stats();
        assert_eq!(len, 0, "returned scratch buffer must be cleared");
        assert!(
            cap >= payload.len() + header.len(),
            "SendBufGuard must restore scratch buffer capacity across unwind (cap={cap})"
        );
        clear_send_buf();
    }
}
