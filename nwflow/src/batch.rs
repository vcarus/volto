//! Several datagrams on a connected UDP socket in one `sendmsg_x`.
//!
//! `sendmsg_x` is a system call Apple does not document. quinn-udp calls it for its
//! `fast-apple-datapath` feature. The shim looks it up with `dlsym` the first time it is asked. A
//! system without it still runs the binary, and there [`usable`] says no.

use std::ffi::c_uint;
use std::io::{self, IoSlice};
use std::os::fd::{AsRawFd as _, BorrowedFd};

use crate::ffi;

/// Whether [`send`] can be called: the system has `sendmsg_x`, and no call has failed with an error
/// that says it does not work here.
#[must_use]
pub fn usable() -> bool {
    // SAFETY: the shim's entry point takes no argument and is safe from any thread.
    unsafe { ffi::nwshim_sendmsg_x_usable() != 0 }
}

/// Upper bound of one `nwshim_sendmsg_x` call (`SENDMSG_X_MAX` in `shim.c`).
const MAX_BATCH: usize = 64;

/// Writes `datagrams` on `socket`, a connected UDP socket, with one `sendmsg_x`. Each datagram is
/// its two parts in a row.
///
/// Returns how many of the first datagrams the kernel took. It may be fewer than given: at most
/// 64, and the batch stops before a datagram larger than the socket's send buffer. The rest were
/// not sent.
///
/// # Errors
///
/// The kernel's error when it took none: for example `EWOULDBLOCK`, `EMSGSIZE` when the first
/// datagram is larger than the send buffer, or `ECONNREFUSED` once after the peer's closed port
/// refused an earlier datagram. `ENOSYS` when [`usable`] says no. An `ENOSYS`, `ENOTSUP`,
/// `EOPNOTSUPP` or `EINVAL` from the kernel makes [`usable`] say no from then on.
pub fn send(socket: BorrowedFd<'_>, datagrams: &[[IoSlice<'_>; 2]]) -> io::Result<usize> {
    let count = c_uint::try_from(datagrams.len().min(MAX_BATCH)).unwrap_or(c_uint::MAX);
    // SAFETY: `IoSlice` is ABI compatible with `struct iovec` on Unix, as its documentation
    // guarantees, so `datagrams` is `2 * count` iovecs in a row, of which the shim reads at most
    // 128. They and `socket` are valid for the call. Neither the shim nor the kernel keeps them.
    let sent =
        unsafe { ffi::nwshim_sendmsg_x(socket.as_raw_fd(), datagrams.as_ptr().cast(), count) };
    usize::try_from(sent).map_err(|_| io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::os::fd::AsFd as _;
    use std::time::{Duration, Instant};

    use super::*;

    /// A sender connected to a receiver, both on loopback.
    fn pair() -> (UdpSocket, UdpSocket) {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        (sender, receiver)
    }

    /// `count` datagrams of different sizes, each a header and a payload.
    fn parts(count: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
        (0..count)
            .map(|nth| {
                let tag = u8::try_from(nth).unwrap();
                (vec![tag; 3 + nth * 5], vec![0x80 | tag; nth * 191 % 1400])
            })
            .collect()
    }

    fn slices(parts: &[(Vec<u8>, Vec<u8>)]) -> Vec<[IoSlice<'_>; 2]> {
        parts
            .iter()
            .map(|(header, payload)| [IoSlice::new(header), IoSlice::new(payload)])
            .collect()
    }

    fn assert_arrive(receiver: &UdpSocket, parts: &[(Vec<u8>, Vec<u8>)]) {
        let mut buffer = [0; 2048];
        for (nth, (header, payload)) in parts.iter().enumerate() {
            let length = receiver.recv(&mut buffer).unwrap();
            assert_eq!(
                buffer[..length],
                [&header[..], payload].concat(),
                "datagram {nth}"
            );
        }
    }

    #[test]
    fn eight_datagrams_of_two_parts_arrive_whole_and_in_order() {
        assert!(usable());
        let (sender, receiver) = pair();
        let parts = parts(8);
        assert_eq!(send(sender.as_fd(), &slices(&parts)).unwrap(), 8);
        assert_arrive(&receiver, &parts);
    }

    #[test]
    fn an_empty_batch_sends_zero_and_keeps_sendmsg_x_usable() {
        assert!(usable());
        let (sender, _receiver) = pair();
        assert_eq!(send(sender.as_fd(), &[]).unwrap(), 0);
        assert!(usable());
    }

    #[test]
    fn a_batch_of_one_arrives() {
        let (sender, receiver) = pair();
        let parts = vec![(b"head".to_vec(), b"payload".to_vec())];
        assert_eq!(send(sender.as_fd(), &slices(&parts)).unwrap(), 1);
        assert_arrive(&receiver, &parts);
    }

    /// A datagram larger than the socket's send buffer ends the batch before it, and the count says
    /// so. The buffer of a UDP socket is 9216 bytes by default, and no buffer holds 70,000.
    #[test]
    fn a_datagram_larger_than_the_send_buffer_ends_the_batch() {
        let (sender, receiver) = pair();
        let mut parts = parts(4);
        parts[2].1 = vec![0xee; 70_000];
        assert_eq!(send(sender.as_fd(), &slices(&parts)).unwrap(), 2);
        assert_arrive(&receiver, &parts[..2]);
    }

    /// Once the peer's closed port has refused a datagram, the next call fails with
    /// `ECONNREFUSED`, and a later call sends. A refusal fails one call: an answer to another
    /// datagram that arrives late can fail one more, so further refusals are allowed up to one
    /// call's datagrams. The refusal does not stop [`usable`].
    #[test]
    fn a_closed_port_fails_one_call_with_connection_refused() {
        let (sender, receiver) = pair();
        drop(receiver);
        let parts = parts(2);
        let datagrams = slices(&parts);
        // The refusal arrives as an ICMP message some time after a datagram, so the calls repeat
        // until one fails.
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = loop {
            match send(sender.as_fd(), &datagrams) {
                Ok(sent) => assert_eq!(sent, 2),
                Err(error) => break error,
            }
            assert!(Instant::now() < deadline, "no call was refused");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
        let mut late = 0;
        let sent = loop {
            match send(sender.as_fd(), &datagrams) {
                Ok(sent) => break sent,
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
                    late += 1;
                    assert!(late <= datagrams.len(), "{late} more calls were refused");
                }
            }
        };
        assert_eq!(sent, 2);
        assert!(usable());
    }

    #[test]
    fn batch_above_max_caps_at_max_batch_and_keeps_sendmsg_x_usable() {
        assert!(usable());
        let (sender, receiver) = pair();
        // Keep each datagram small (8 bytes total) so the socket send buffer does not truncate
        // the batch before the 64-message `MAX_BATCH` ceiling.
        let parts: Vec<(Vec<u8>, Vec<u8>)> = (0..(MAX_BATCH + 5))
            .map(|nth| {
                let tag = u8::try_from(nth).unwrap();
                (vec![tag; 4], vec![0x80 | tag; 4])
            })
            .collect();
        let sent = send(sender.as_fd(), &slices(&parts)).unwrap();
        assert!(sent > 0 && sent <= MAX_BATCH, "sent {sent} datagrams");
        assert_arrive(&receiver, &parts[..sent]);
        assert!(usable());
    }

    #[test]
    fn sendmsg_x_rejects_null_iov_with_einval_without_disabling_usable() {
        const EINVAL: i32 = 22;
        assert!(usable());
        let (sender, _receiver) = pair();
        // SAFETY: `nwshim_sendmsg_x` checks for a null `iov` before reading from it and returns
        // `-1` with `errno = EINVAL`.
        let sent = unsafe { ffi::nwshim_sendmsg_x(sender.as_raw_fd(), std::ptr::null(), 1) };
        assert_eq!(sent, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EINVAL));
        assert!(usable());
    }

    #[test]
    fn nwshim_open_rejects_null_callbacks_with_einval() {
        use std::ffi::{c_int, c_void};

        const EINVAL: i32 = 22;

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct RawCallbacks {
            ctx: *mut c_void,
            recv: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize)>,
            recv_end: Option<unsafe extern "C" fn(*mut c_void)>,
            event: Option<
                unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, *const ffi::Path) -> c_int,
            >,
            drain: Option<unsafe extern "C" fn(*mut c_void, *mut ffi::Shim)>,
            sent: Option<unsafe extern "C" fn(*mut c_void, usize, c_int, c_int) -> c_int>,
            release: Option<unsafe extern "C" fn(*mut c_void)>,
        }

        unsafe extern "C" fn noop_recv(_: *mut c_void, _: *const u8, _: usize) {}
        unsafe extern "C" fn noop_recv_end(_: *mut c_void) {}
        unsafe extern "C" fn noop_event(
            _: *mut c_void,
            _: c_int,
            _: c_int,
            _: c_int,
            _: *const ffi::Path,
        ) -> c_int {
            0
        }
        unsafe extern "C" fn noop_drain(_: *mut c_void, _: *mut ffi::Shim) {}
        unsafe extern "C" fn noop_sent(_: *mut c_void, _: usize, _: c_int, _: c_int) -> c_int {
            0
        }
        unsafe extern "C" fn noop_release(_: *mut c_void) {}

        let ip = c"127.0.0.1";
        // SAFETY: `nwshim_open` validates `cb` before dereferencing it.
        let raw = unsafe { ffi::nwshim_open(ip.as_ptr(), 443, 0, 1, std::ptr::null()) };
        assert!(raw.is_null());
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EINVAL));

        let complete = RawCallbacks {
            ctx: std::ptr::null_mut(),
            recv: Some(noop_recv),
            recv_end: Some(noop_recv_end),
            event: Some(noop_event),
            drain: Some(noop_drain),
            sent: Some(noop_sent),
            release: Some(noop_release),
        };
        let cases: [(&str, fn(&mut RawCallbacks)); 6] = [
            ("recv", |cb| cb.recv = None),
            ("recv_end", |cb| cb.recv_end = None),
            ("event", |cb| cb.event = None),
            ("drain", |cb| cb.drain = None),
            ("sent", |cb| cb.sent = None),
            ("release", |cb| cb.release = None),
        ];
        for (name, clear) in cases {
            let mut cb = complete;
            clear(&mut cb);
            // SAFETY: `RawCallbacks` is `#[repr(C)]` with `Option<extern "C" fn>` fields matching
            // `struct nwshim_callbacks`; `nwshim_open` rejects any null callback with `EINVAL`.
            let raw = unsafe {
                ffi::nwshim_open(
                    ip.as_ptr(),
                    443,
                    0,
                    1,
                    (&raw const cb).cast::<ffi::Callbacks>(),
                )
            };
            assert!(raw.is_null(), "expected NULL for missing {name} callback");
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(EINVAL),
                "expected EINVAL for missing {name} callback"
            );
        }
    }
}
