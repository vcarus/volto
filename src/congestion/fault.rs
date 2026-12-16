//! A panic of the controller on demand, for the tests of what a panic under quinn's connection
//! driver does. Compiled into test builds only, so no release build can panic here.
//!
//! A test arms one controller through its own field ([`Fault`]), or, in a child process that runs
//! one test alone ([`run_alone`]), the next controller of the process to reach a given place
//! ([`arm_next`]). The second form reaches a controller that a server or a client builds inside
//! quinn, which a test cannot name. It is a process-wide switch, so only a child process of a
//! single test may set it: every other test in the process would otherwise be the one to panic.

use std::sync::atomic::{AtomicU8, Ordering};

/// Where a controller panics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Nowhere.
    #[default]
    None,
    /// At the end of every ACK batch.
    OnEndAcks,
    /// At every reading of the window.
    Window,
}

impl Fault {
    /// The value of [`NEXT`] that arms this place.
    const fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::OnEndAcks => 1,
            Self::Window => 2,
        }
    }
}

/// The process-wide switch of [`arm_next`]: the place armed, as [`Fault::code`].
static NEXT: AtomicU8 = AtomicU8::new(Fault::None.code());

/// Makes the next controller of this process that reaches `at` panic there, once. Only the test a
/// child process of [`run_alone`] runs may call it.
pub(crate) fn arm_next(at: Fault) {
    NEXT.store(at.code(), Ordering::SeqCst);
}

/// Panics when `fault` is `at`, or when [`arm_next`] armed the switch at `at`, which this then
/// disarms.
pub(super) fn strike(fault: Fault, at: Fault) {
    let armed = at != Fault::None
        && NEXT
            .compare_exchange(
                at.code(),
                Fault::None.code(),
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok();
    if fault == at || armed {
        panic!("the congestion controller's test fault at {at:?}");
    }
}

/// Set in the environment of a child process that runs one test alone ([`run_alone`]).
pub(crate) const PANIC_CHILD: &str = "VOLTO_TEST_PANIC_CHILD";

/// Whether this process is the child [`run_alone`] started.
pub(crate) fn in_child() -> bool {
    std::env::var_os(PANIC_CHILD).is_some()
}

/// What a child process that ran the test `name` alone did: its exit status and what it wrote.
///
/// The child runs the same test binary with the test filtered to itself and [`PANIC_CHILD`] set.
/// A test whose scenario can end the process, or that sets the switch of [`arm_next`], runs there,
/// so that the suite survives it and no other test meets the switch. The child bounds each of its
/// own waits, so the parent waits for it without a bound of its own.
pub(crate) fn run_alone(name: &str) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(PANIC_CHILD, "1")
        .output()
        .expect("run the child process")
}
