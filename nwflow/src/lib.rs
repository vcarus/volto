//! One UDP flow over Apple's Network.framework, and a batched send on a UDP socket, behind a safe
//! interface.
//!
//! The flow is a connected `nw_connection` to one address. Every callback of [`Handler`] runs on
//! the flow's private serial dispatch queue, one at a time. The C side is `shim.c`; this file holds
//! the FFI and the ownership around it. The handler lives as long as the shim, which frees itself
//! once the framework holds no block that can run on the flow's queue.
//!
//! [`batch`] writes several datagrams on a connected UDP socket in one `sendmsg_x`.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod batch;

use std::ffi::{CStr, c_int, c_void};
use std::io;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::sync::Arc;

mod ffi {
    use std::ffi::{c_char, c_int, c_uint, c_void};

    /// The shim's flow, opaque here.
    #[repr(C)]
    pub struct Shim {
        _opaque: [u8; 0],
    }

    pub const READY: c_int = 1;
    pub const WAITING: c_int = 2;
    pub const FAILED: c_int = 3;
    pub const VIABLE: c_int = 4;
    pub const NOT_VIABLE: c_int = 5;
    pub const RECV_ERROR: c_int = 6;
    pub const BETTER_PATH: c_int = 7;
    pub const NO_BETTER_PATH: c_int = 8;

    /// `struct nwshim_path`. Both strings are NUL-terminated by the shim.
    #[repr(C)]
    pub struct Path {
        pub interface: [u8; 32],
        pub local_ip: [u8; 64],
        pub local_port: u16,
        pub max_datagram: u32,
    }

    /// `struct nwshim_callbacks`.
    #[repr(C)]
    pub struct Callbacks {
        pub ctx: *mut c_void,
        pub recv: unsafe extern "C" fn(*mut c_void, *const u8, usize),
        pub recv_end: unsafe extern "C" fn(*mut c_void),
        pub event: unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, *const Path) -> c_int,
        pub drain: unsafe extern "C" fn(*mut c_void, *mut Shim),
        pub sent: unsafe extern "C" fn(*mut c_void, usize, c_int, c_int) -> c_int,
        pub release: unsafe extern "C" fn(*mut c_void),
    }

    // SAFETY: declarations match nwflow/shim.h.
    unsafe extern "C" {
        pub fn nwshim_open(
            remote_ip: *const c_char,
            remote_port: u16,
            interface: c_uint,
            recv_outstanding: c_uint,
            cb: *const Callbacks,
        ) -> *mut Shim;
        pub fn nwshim_drain_soon(s: *mut Shim);
        pub fn nwshim_send(s: *mut Shim, buf: *const u8, len: usize);
        pub fn nwshim_close(s: *mut Shim);
        pub fn nwshim_sendmsg_x_usable() -> c_int;
        pub fn nwshim_sendmsg_x(fd: c_int, iov: *const c_void, count: c_uint) -> isize;
    }
}

/// An error the framework reported: its `nw_error_domain_t` and code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub domain: i32,
    pub code: i32,
}

/// `nw_error_domain_posix`.
const POSIX: i32 = 1;

impl Error {
    /// The POSIX error number, when the error is one.
    #[must_use]
    pub fn posix(self) -> Option<i32> {
        (self.domain == POSIX).then_some(self.code)
    }

    /// `None` for the shim's "no error" of domain 0 and code 0.
    fn from_raw(domain: c_int, code: c_int) -> Option<Self> {
        (domain != 0 || code != 0).then_some(Self { domain, code })
    }
}

/// The path a ready flow runs on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// The name of the path's first interface, empty when it names none.
    pub interface: String,
    /// The flow's local endpoint, `None` when the path reports none.
    pub local: Option<SocketAddr>,
    /// The largest datagram the path takes.
    pub max_datagram: usize,
}

/// What the framework reports about the flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Ready(Path),
    Waiting(Option<Error>),
    /// The flow failed. No event follows, and no receive is posted again.
    Failed(Option<Error>),
    Viable(bool),
    /// Whether the framework sees a better path than the flow's.
    BetterPath(bool),
    /// A receive failed. The shim posts it again only after a datagram arrives, so receives that
    /// fail in a row stop after the number kept posted.
    ReceiveError(Option<Error>),
}

/// The callbacks of one flow. Each runs on the flow's queue, so none may block. A panic in any
/// callback or in `Drop` is caught at the FFI boundary before it can unwind into `libdispatch` or
/// `Network.framework`, and a callback panic notifies [`Handler::panicked`].
pub trait Handler: Send + Sync + 'static {
    /// One datagram. The slice is the framework's buffer and lives only for the call.
    fn received(&self, datagram: &[u8]);
    /// After the run of [`Handler::received`] calls the queue had ready.
    fn received_all(&self);
    /// Returns whether to ask for a [`Handler::drain`].
    fn event(&self, event: Event) -> bool;
    /// Asked for by [`Flow::drain_soon`]: send what is queued through `out`. Everything sent in one
    /// call goes in one `nw_connection_batch`.
    fn drain(&self, out: &mut Sender<'_>);
    /// The `count` datagrams of one drain have completed, with the error of the last one. Returns
    /// whether to ask for another drain.
    fn sent(&self, count: usize, error: Option<Error>) -> bool;
    /// Called on the flow's queue when [`Handler::received`], [`Handler::received_all`],
    /// [`Handler::event`], [`Handler::drain`], or [`Handler::sent`] panics, so the owner can fail
    /// the flow instead of leaving it half-stalled.
    fn panicked(&self) {}
}

/// Stack-allocated NUL-terminated ASCII IP literal passed to `nwshim_open`.
///
/// The longest textual IPv6 representation (including IPv4-mapped form) is 45 bytes plus 1 NUL
/// terminator (46 <= 48), avoiding per-open heap allocations.
struct IpCString {
    buf: [u8; 48],
    len: usize,
}

impl IpCString {
    /// Formats `ip` into a NUL-terminated stack buffer and validates NUL termination once.
    fn from_ip(ip: IpAddr) -> io::Result<Self> {
        let mut buf = [0u8; 48];
        let mut cursor = io::Cursor::new(&mut buf[..47]);
        io::Write::write_fmt(&mut cursor, format_args!("{ip}"))?;
        let len = usize::try_from(cursor.position()).map_err(io::Error::other)?;
        buf[len] = 0;
        CStr::from_bytes_with_nul(&buf[..=len]).map_err(io::Error::other)?;
        Ok(Self { buf, len })
    }

    fn as_c_str(&self) -> &CStr {
        // SAFETY: `from_ip` validated with `CStr::from_bytes_with_nul` that `buf[..len]` has no
        // interior NUL and `buf[len] == 0`, and neither field is mutated after construction.
        unsafe { CStr::from_bytes_with_nul_unchecked(&self.buf[..=self.len]) }
    }
}

/// One open flow. Dropping it cancels the flow and does not wait, so it may happen inside a
/// callback. No callback starts once the flow's queue sees the drop; one already running on that
/// queue may still call the handler, which lives until the shim releases it.
pub struct Flow<H: Handler> {
    raw: NonNull<ffi::Shim>,
    _handler: PhantomData<Arc<H>>,
}

// SAFETY: the shim's entry point that `Flow` calls from `&self` (`nwshim_drain_soon`) is safe from
// any thread, and `nwshim_close` runs once, from `drop`, on any thread.
unsafe impl<H: Handler> Send for Flow<H> {}
// SAFETY: as for `Send`.
unsafe impl<H: Handler> Sync for Flow<H> {}

impl<H: Handler> Flow<H> {
    /// Opens a flow to `remote` with `receives` receives kept posted. The state arrives later, as
    /// events.
    ///
    /// With `interface`, the flow is held to that interface's type (Wi-Fi, wired, cellular or
    /// loopback): the framework has no public call that requires one interface by its index without
    /// a path update first. Without `interface`, a flow to an address that is not loopback is kept
    /// off the loopback interface. Loopback here is 127.0.0.0/8, `::1`, and an IPv4-mapped address
    /// in 127.0.0.0/8, which is reachable over the loopback interface only.
    ///
    /// # Errors
    ///
    /// When `receives` is 0, `interface` does not exist or has no such type, the framework refuses
    /// the endpoint or the connection, or memory runs out.
    pub fn open(
        remote: SocketAddr,
        interface: Option<NonZeroU32>,
        receives: u32,
        handler: Arc<H>,
    ) -> io::Result<Self> {
        if receives == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receives must be non-zero",
            ));
        }
        let ip = IpCString::from_ip(remote.ip())?;
        let handler = Arc::into_raw(handler);
        let callbacks = ffi::Callbacks {
            ctx: handler.cast_mut().cast(),
            recv: recv::<H>,
            recv_end: recv_end::<H>,
            event: event::<H>,
            drain: drain::<H>,
            sent: sent::<H>,
            release: release::<H>,
        };
        // SAFETY: `ip` is NUL-terminated and `callbacks` lives through the call, which copies it.
        // The shim gives `ctx` back through `release` once, after its last callback, and the
        // trampolines take it as `*const H`.
        let raw = unsafe {
            ffi::nwshim_open(
                ip.as_c_str().as_ptr(),
                remote.port(),
                interface.map_or(0, NonZeroU32::get),
                receives,
                &raw const callbacks,
            )
        };
        let Some(raw) = NonNull::new(raw) else {
            let error = io::Error::last_os_error();
            // SAFETY: a shim that returns NULL keeps no `ctx` and makes no callback, so this is the
            // one owner of the `Arc` made above.
            drop(unsafe { Arc::from_raw(handler) });
            return Err(error);
        };
        Ok(Self {
            raw,
            _handler: PhantomData,
        })
    }

    /// Asks for one [`Handler::drain`] on the flow's queue, and returns at once.
    pub fn drain_soon(&self) {
        // SAFETY: `raw` is open until `drop`.
        unsafe { ffi::nwshim_drain_soon(self.raw.as_ptr()) }
    }
}

impl<H: Handler> Drop for Flow<H> {
    fn drop(&mut self) {
        // SAFETY: `raw` is open, and this is the one close; `raw` is not used after it.
        unsafe { ffi::nwshim_close(self.raw.as_ptr()) }
    }
}

/// Sends datagrams inside one [`Handler::drain`].
pub struct Sender<'a> {
    raw: NonNull<ffi::Shim>,
    _drain: PhantomData<&'a mut ffi::Shim>,
}

impl Sender<'_> {
    /// Sends one datagram. The bytes are copied before this returns.
    pub fn send(&mut self, datagram: &[u8]) {
        // SAFETY: a `Sender` exists only inside the shim's drain callback, where `nwshim_send` is
        // allowed, and the slice is valid for the call.
        unsafe { ffi::nwshim_send(self.raw.as_ptr(), datagram.as_ptr(), datagram.len()) }
    }
}

/// Calls `f` with the handler behind a callback's `ctx` inside `catch_unwind`, returning `failed`
/// and notifying [`Handler::panicked`] (itself guarded against unwinding) if `f` panics.
///
/// # Safety
///
/// `ctx` is the pointer [`Flow::open`] passed to the shim, and the shim has not yet called
/// `release`.
unsafe fn guarded_with_handler<H: Handler, R>(
    ctx: *mut c_void,
    failed: R,
    f: impl FnOnce(&H) -> R,
) -> R {
    // SAFETY: by the contract, `ctx` came from `Arc::into_raw` and the `Arc` is alive for the
    // duration of this call.
    let handler = unsafe { &*ctx.cast_const().cast::<H>() };
    catch_unwind(AssertUnwindSafe(|| f(handler))).unwrap_or_else(|_| {
        let _ = catch_unwind(AssertUnwindSafe(|| handler.panicked()));
        failed
    })
}

/// # Safety
///
/// `ctx` is the pointer [`Flow::open`] passed to the shim, and `release` has not run. `data` is
/// null or points at `len` bytes that live for the call.
unsafe extern "C" fn recv<H: Handler>(ctx: *mut c_void, data: *const u8, len: usize) {
    let datagram: &[u8] = if data.is_null() || len == 0 {
        // An empty datagram may come with a null `data`: libdispatch maps an empty object to no
        // buffer. `from_raw_parts` needs a non-null pointer even for no bytes, so no pointer is
        // read here.
        &[]
    } else {
        // SAFETY: `data` is not null and points at `len` bytes that live for the call.
        unsafe { std::slice::from_raw_parts(data, len) }
    };
    // SAFETY: the shim passes its `ctx` before `release`.
    unsafe { guarded_with_handler::<H, ()>(ctx, (), |h| h.received(datagram)) };
}

/// # Safety
///
/// `ctx` is the pointer [`Flow::open`] passed to the shim, and `release` has not run.
unsafe extern "C" fn recv_end<H: Handler>(ctx: *mut c_void) {
    // SAFETY: the shim passes its `ctx` before `release`.
    unsafe { guarded_with_handler::<H, ()>(ctx, (), Handler::received_all) };
}

/// # Safety
///
/// `ctx` is the pointer [`Flow::open`] passed to the shim, and `release` has not run. With a ready
/// event, `path` is null or points at a path that lives for the call.
unsafe extern "C" fn event<H: Handler>(
    ctx: *mut c_void,
    event: c_int,
    domain: c_int,
    code: c_int,
    path: *const ffi::Path,
) -> c_int {
    // SAFETY: the shim passes its `ctx` before `release`, and when `path` is non-null on a ready
    // event it points at a valid `ffi::Path` for the duration of this call.
    unsafe {
        guarded_with_handler::<H, c_int>(ctx, 0, |h| {
            let error = Error::from_raw(domain, code);
            let event = match event {
                ffi::READY => {
                    let Some(path) = path.as_ref() else {
                        return 0;
                    };
                    Event::Ready(path_from(path))
                }
                ffi::WAITING => Event::Waiting(error),
                ffi::FAILED => Event::Failed(error),
                ffi::VIABLE => Event::Viable(true),
                ffi::NOT_VIABLE => Event::Viable(false),
                ffi::RECV_ERROR => Event::ReceiveError(error),
                ffi::BETTER_PATH => Event::BetterPath(true),
                ffi::NO_BETTER_PATH => Event::BetterPath(false),
                _ => return 0,
            };
            c_int::from(h.event(event))
        })
    }
}

/// # Safety
///
/// `ctx` is the pointer [`Flow::open`] passed to the shim, and `release` has not run. `s` is null
/// or the shim inside its drain callback.
unsafe extern "C" fn drain<H: Handler>(ctx: *mut c_void, s: *mut ffi::Shim) {
    let Some(raw) = NonNull::new(s) else { return };
    let mut out = Sender {
        raw,
        _drain: PhantomData,
    };
    // SAFETY: the shim passes its `ctx` before `release`. Returning normally after a panic lets
    // `shim.c`'s `send_last(s)` submit and release `s->held` inside `nw_connection_batch`.
    unsafe { guarded_with_handler::<H, ()>(ctx, (), |h| h.drain(&mut out)) };
}

/// # Safety
///
/// `ctx` is the pointer [`Flow::open`] passed to the shim, and `release` has not run.
unsafe extern "C" fn sent<H: Handler>(
    ctx: *mut c_void,
    count: usize,
    domain: c_int,
    code: c_int,
) -> c_int {
    // SAFETY: the shim passes its `ctx` before `release`.
    unsafe {
        guarded_with_handler::<H, c_int>(ctx, 0, |h| {
            c_int::from(h.sent(count, Error::from_raw(domain, code)))
        })
    }
}

/// # Safety
///
/// `ctx` is the pointer [`Flow::open`] passed to the shim, and no callback uses it after this one.
unsafe extern "C" fn release<H: Handler>(ctx: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the shim calls this once, after its last callback, with the `ctx` that
        // `Flow::open` made from `Arc::into_raw`.
        drop(unsafe { Arc::from_raw(ctx.cast_const().cast::<H>()) });
    }));
}

fn path_from(raw: &ffi::Path) -> Path {
    fn text(bytes: &[u8]) -> &str {
        CStr::from_bytes_until_nul(bytes)
            .ok()
            .and_then(|s| s.to_str().ok())
            .unwrap_or_default()
    }
    let local = text(&raw.local_ip)
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, raw.local_port));
    Path {
        interface: text(&raw.interface).to_owned(),
        local,
        max_datagram: usize::try_from(raw.max_datagram).unwrap_or(usize::MAX),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Records the datagrams it receives.
    #[derive(Default)]
    struct Received(Mutex<Vec<Vec<u8>>>);

    impl Handler for Received {
        fn received(&self, datagram: &[u8]) {
            self.0.lock().unwrap().push(datagram.to_vec());
        }
        fn received_all(&self) {}
        fn event(&self, _event: Event) -> bool {
            false
        }
        fn drain(&self, _out: &mut Sender<'_>) {}
        fn sent(&self, _count: usize, _error: Option<Error>) -> bool {
            false
        }
    }

    /// An empty datagram may come with no buffer: libdispatch's map of an empty object gives a null
    /// pointer. The handler gets an empty slice.
    #[test]
    fn an_empty_datagram_with_a_null_pointer_is_an_empty_slice() {
        let handler = Arc::new(Received::default());
        let ctx = Arc::into_raw(handler.clone()).cast_mut().cast();
        // SAFETY: `ctx` holds a reference of a live handler, which `release` gives up once, after
        // the one other call, and a null `data` with no length is allowed.
        unsafe { recv::<Received>(ctx, std::ptr::null(), 0) };
        // SAFETY: as above.
        unsafe { release::<Received>(ctx) };
        assert_eq!(*handler.0.lock().unwrap(), [Vec::<u8>::new()]);
    }

    /// A `READY` event carrying a null `path` pointer returns `0` cleanly without dereferencing
    /// the pointer or invoking `Handler::event`.
    #[test]
    fn ready_event_with_null_path_returns_zero() {
        let handler = Arc::new(Received::default());
        let ctx = Arc::into_raw(handler).cast_mut().cast();
        // SAFETY: `ctx` holds a live handler reference released below, and a null `path` is
        // guarded defensively by `event`.
        let ret = unsafe { event::<Received>(ctx, ffi::READY, 0, 0, std::ptr::null()) };
        assert_eq!(ret, 0);
        // SAFETY: as above.
        unsafe { release::<Received>(ctx) };
    }

    #[test]
    fn ip_c_string_formats_ipv4_and_max_length_ipv6_on_stack() {
        for text in [
            "127.0.0.1",
            "255.255.255.255",
            "::1",
            "::ffff:255.255.255.255",
            "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
        ] {
            let ip: IpAddr = text.parse().expect("valid IP literal");
            let expected = ip.to_string();
            let cstr = IpCString::from_ip(ip).expect("stack IP C-string");
            assert_eq!(cstr.as_c_str().to_str().expect("valid UTF-8"), expected);
            assert_eq!(cstr.as_c_str().to_bytes().len(), cstr.len);
            assert!(
                cstr.as_c_str().to_bytes_with_nul().len() <= 48,
                "fits in 48-byte stack buffer for {text}"
            );
        }
    }

    #[test]
    fn opening_with_zero_receives_rejects_before_ffi() {
        let remote = SocketAddr::from(([127, 0, 0, 1], 443));
        for interface in [None, NonZeroU32::new(u32::MAX)] {
            let handler = Arc::new(Received::default());
            let Err(error) = Flow::open(remote, interface, 0, handler) else {
                panic!("expected InvalidInput for receives == 0");
            };
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
            assert_eq!(error.raw_os_error(), None, "{error}");
        }
    }

    #[test]
    fn opening_on_a_nonexistent_interface_reports_enxio() {
        const ENXIO: i32 = 6;
        let remote = SocketAddr::from(([127, 0, 0, 1], 443));
        let handler = Arc::new(Received::default());
        let Err(error) = Flow::open(remote, NonZeroU32::new(u32::MAX), 1, handler) else {
            panic!("expected ENXIO for nonexistent interface index");
        };
        assert_eq!(error.raw_os_error(), Some(ENXIO), "{error}");
    }

    /// Fault-injecting handler that panics in every callback, optionally panics inside
    /// `panicked()`, and panics in `Drop` when `release` drops its `Arc`.
    struct Panicking {
        panicked_calls: Arc<std::sync::atomic::AtomicUsize>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
        panic_in_panicked: bool,
    }

    impl Handler for Panicking {
        fn received(&self, _datagram: &[u8]) {
            panic!("fault in received");
        }
        fn received_all(&self) {
            panic!("fault in received_all");
        }
        fn event(&self, _event: Event) -> bool {
            panic!("fault in event");
        }
        fn drain(&self, _out: &mut Sender<'_>) {
            panic!("fault in drain");
        }
        fn sent(&self, _count: usize, _error: Option<Error>) -> bool {
            panic!("fault in sent");
        }
        fn panicked(&self) {
            self.panicked_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.panic_in_panicked {
                panic!("secondary fault in panicked");
            }
        }
    }

    impl Drop for Panicking {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
            panic!("fault in release drop");
        }
    }

    /// Every `extern "C"` trampoline catches panics, returns its safe fallback (`()` or `0`),
    /// invokes `Handler::panicked` (even if `panicked` itself panics), and `release` catches a
    /// panicking `Drop`.
    #[test]
    fn all_six_ffi_callbacks_catch_panics_and_report_to_handler() {
        for panic_in_panicked in [false, true] {
            let panicked_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let handler = Arc::new(Panicking {
                panicked_calls: panicked_calls.clone(),
                dropped: dropped.clone(),
                panic_in_panicked,
            });
            let ctx = Arc::into_raw(handler).cast_mut().cast();
            let payload = [1_u8, 2, 3];
            let dummy_shim = NonNull::<ffi::Shim>::dangling().as_ptr();

            // SAFETY: `ctx` came from `Arc::into_raw` and remains live until `release` below;
            // `Panicking::drain` panics before touching `Sender`, so `dummy_shim` is never passed
            // to `nwshim_send`.
            unsafe {
                recv::<Panicking>(ctx, payload.as_ptr(), payload.len());
                recv_end::<Panicking>(ctx);
                assert_eq!(
                    event::<Panicking>(ctx, ffi::VIABLE, 0, 0, std::ptr::null()),
                    0
                );
                drain::<Panicking>(ctx, dummy_shim);
                assert_eq!(sent::<Panicking>(ctx, 1, 0, 0), 0);
                assert_eq!(
                    panicked_calls.load(std::sync::atomic::Ordering::SeqCst),
                    5,
                    "each of the five pre-release callbacks must report to panicked()"
                );
                release::<Panicking>(ctx);
            }
            assert!(
                dropped.load(std::sync::atomic::Ordering::SeqCst),
                "release must drop the handler even when Drop panics"
            );
        }
    }

    /// A mid-batch panic inside `drain` after queueing one datagram on a live loopback `Flow`
    /// returns normally to `shim.c` so `send_last` flushes `s->held` inside `nw_connection_batch`
    /// and `finalize` frees the shim without aborting.
    #[test]
    fn live_flow_drain_mid_batch_panic_flushes_held_datagram_and_closes_cleanly() {
        use std::net::UdpSocket;
        use std::sync::mpsc;
        use std::time::Duration;

        struct MidBatchDrainPanic {
            ready_tx: Mutex<Option<mpsc::Sender<()>>>,
            panicked_tx: Mutex<Option<mpsc::Sender<()>>>,
        }

        impl Handler for MidBatchDrainPanic {
            fn received(&self, _datagram: &[u8]) {}
            fn received_all(&self) {}
            fn event(&self, event: Event) -> bool {
                if matches!(event, Event::Ready(_))
                    && let Some(tx) = self.ready_tx.lock().unwrap().take()
                {
                    let _ = tx.send(());
                }
                false
            }
            fn drain(&self, out: &mut Sender<'_>) {
                out.send(b"held-before-panic");
                panic!("mid-batch drain fault");
            }
            fn sent(&self, _count: usize, _error: Option<Error>) -> bool {
                false
            }
            fn panicked(&self) {
                if let Some(tx) = self.panicked_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").expect("bind loopback peer");
        peer.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set peer read timeout");
        let remote = peer.local_addr().expect("peer local addr");

        let (ready_tx, ready_rx) = mpsc::channel();
        let (panicked_tx, panicked_rx) = mpsc::channel();
        let handler = Arc::new(MidBatchDrainPanic {
            ready_tx: Mutex::new(Some(ready_tx)),
            panicked_tx: Mutex::new(Some(panicked_tx)),
        });
        let flow = Flow::open(remote, None, 4, handler).expect("open loopback flow");
        ready_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("flow became ready");

        flow.drain_soon();
        panicked_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("mid-batch drain panic reported");

        let mut buf = [0_u8; 64];
        let (len, _) = peer.recv_from(&mut buf).expect("send_last flushed s->held");
        assert_eq!(&buf[..len], b"held-before-panic");
        drop(flow);
    }
}
