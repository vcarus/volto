//! Where a flood benchmark's server runs: on the proxy runtime every benchmark shares, or on a
//! runtime of its own confined to some CPUs, with every other thread of the process on the rest.
//!
//! The server is in the test's process, so it cannot be started under `taskset`. The nearest thing
//! is done instead: a runtime with one worker thread per CPU the server is given, each of its
//! threads pinned to those CPUs with `sched_setaffinity` as it starts, and every other thread of the
//! process (the test's runtime, which carries the tunnel's client and its targets, and the threads
//! the flooders are started from) pinned to the remaining CPUs. A thread inherits its creator's
//! affinity, so the flooders, started after the pinning from a pinned thread, stay off the server's
//! CPUs. Pinning is Linux only; elsewhere the runtime has the same number of workers and nothing is
//! pinned.

use std::time::Duration;

use crate::common::TestServer;
use crate::measure::{PROXY_THREAD, named_cpu_total, server_runtime, start_proxy};

/// The start of the thread name of every server runtime made here. Linux keeps 15 bytes of a
/// thread name, and the counter after it leaves room.
const CONFINED_PREFIX: &str = "volto-srv-";

/// A CPU list as Linux writes one: `0`, `0-1`, `0,2-3`.
pub(crate) fn cpu_list(text: &str) -> Vec<usize> {
    let mut cpus = Vec::new();
    for part in text
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let number = |value: &str| {
            value
                .trim()
                .parse::<usize>()
                .unwrap_or_else(|_| panic!("{text:?} is not a CPU list"))
        };
        match part.split_once('-') {
            Some((low, high)) => cpus.extend(number(low)..=number(high)),
            None => cpus.push(number(part)),
        }
    }
    cpus.sort_unstable();
    cpus.dedup();
    assert!(!cpus.is_empty(), "{text:?} names no CPU");
    cpus
}

/// `VOLTO_BENCH_SERVER_CPUS`: one CPU list, or several separated by `;`, or `None` when it is unset.
pub(crate) fn server_cpu_sets() -> Option<Vec<Vec<usize>>> {
    let text = std::env::var("VOLTO_BENCH_SERVER_CPUS").ok()?;
    Some(
        text.split(';')
            .filter(|set| !set.trim().is_empty())
            .map(cpu_list)
            .collect(),
    )
}

/// The runtime a server runs on, and how its CPU time is read.
pub(crate) struct Place {
    /// `None` for the shared proxy runtime.
    runtime: Option<tokio::runtime::Runtime>,
    /// The name of the runtime's threads.
    name: &'static str,
    /// The CPUs the server was given, when it was given some.
    cpus: Option<Vec<usize>>,
}

impl Place {
    /// The proxy runtime every benchmark shares, with as many workers as the host has CPUs.
    pub(crate) fn shared() -> Self {
        Self {
            runtime: None,
            name: PROXY_THREAD,
            cpus: None,
        }
    }

    /// A runtime of its own with one worker per CPU in `cpus`. On Linux its threads run on `cpus`
    /// and every other thread of the process is moved to the CPUs the process had that are not in
    /// `cpus`; elsewhere nothing is pinned.
    pub(crate) fn confined(cpus: &[usize]) -> Self {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let number = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name: &'static str = Box::leak(format!("{CONFINED_PREFIX}{number}").into_boxed_str());
        let cpus = cpus.to_vec();

        #[cfg(target_os = "linux")]
        let on_start = {
            let original = linux::original();
            for cpu in &cpus {
                assert!(
                    original.contains(cpu),
                    "CPU {cpu} is not one this process may run on ({original:?})"
                );
            }
            let others: Vec<usize> = original
                .iter()
                .copied()
                .filter(|cpu| !cpus.contains(cpu))
                .collect();
            assert!(
                !others.is_empty(),
                "the server's CPUs {cpus:?} leave none for the client, the targets and the \
                 flooders"
            );
            for (tid, thread) in linux::tasks() {
                if thread.starts_with(CONFINED_PREFIX) {
                    continue;
                }
                // A thread that ended since the listing cannot be pinned, and needs no pinning.
                let _ = linux::pin(tid, &others);
            }
            let server = cpus.clone();
            move || linux::pin(0, &server).expect("pin a server thread")
        };
        #[cfg(not(target_os = "linux"))]
        let on_start = || {};

        let runtime = server_runtime(name, cpus.len(), on_start);
        Self {
            runtime: Some(runtime),
            name,
            cpus: Some(cpus),
        }
    }

    /// Starts a server with `extra` on this runtime.
    pub(crate) fn start(&self, extra: &str) -> TestServer {
        match &self.runtime {
            Some(runtime) => TestServer::start_on(runtime.handle(), extra),
            None => start_proxy(extra),
        }
    }

    /// The CPU time the server's threads have used so far.
    pub(crate) fn cpu(&self) -> Option<Duration> {
        named_cpu_total(self.name)
    }

    /// What the server was given, for the lines.
    pub(crate) fn label(&self) -> String {
        match &self.cpus {
            None => "server on the shared proxy runtime, not pinned".to_owned(),
            Some(cpus) if cfg!(target_os = "linux") => {
                format!("server on CPUs {cpus:?}, {} workers", cpus.len())
            }
            Some(cpus) => format!(
                "server on {} workers, not pinned on {}",
                cpus.len(),
                std::env::consts::OS
            ),
        }
    }

    /// The affinity in force, read back from the kernel: each distinct `Cpus_allowed_list` of the
    /// server's threads, of the flooders' threads and of every other thread, with how many threads
    /// have it.
    pub(crate) fn affinity(&self) -> String {
        #[cfg(target_os = "linux")]
        {
            use std::collections::BTreeMap;
            let mut server: BTreeMap<String, usize> = BTreeMap::new();
            let mut flooders: BTreeMap<String, usize> = BTreeMap::new();
            let mut others: BTreeMap<String, usize> = BTreeMap::new();
            for (tid, thread) in linux::tasks() {
                let Some(allowed) = linux::allowed(&format!("/proc/self/task/{tid}/status")) else {
                    continue;
                };
                if thread == self.name {
                    *server.entry(allowed).or_default() += 1;
                } else if thread == "flooder" {
                    *flooders.entry(allowed).or_default() += 1;
                } else if !thread.starts_with(CONFINED_PREFIX) {
                    *others.entry(allowed).or_default() += 1;
                }
            }
            let text = |map: &BTreeMap<String, usize>| {
                map.iter()
                    .map(|(cpus, count)| format!("{count} on {cpus}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!(
                "affinity in force: server threads {}; flooder threads {}; other threads {}",
                text(&server),
                text(&flooders),
                text(&others)
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            format!(
                "affinity: not pinned, pinning is Linux only and this is {}",
                std::env::consts::OS
            )
        }
    }

    /// Ends the runtime and every task on it, the server's included.
    pub(crate) fn end(self) {
        if let Some(runtime) = self.runtime {
            runtime.shutdown_background();
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::OnceLock;

    /// The CPUs the process could run on before anything here pinned a thread.
    pub(super) fn original() -> &'static [usize] {
        static ORIGINAL: OnceLock<Vec<usize>> = OnceLock::new();
        ORIGINAL.get_or_init(|| {
            let text = allowed("/proc/self/status").expect("the process's Cpus_allowed_list");
            super::cpu_list(&text)
        })
    }

    /// The `Cpus_allowed_list` line of the status file at `path`.
    pub(super) fn allowed(path: &str) -> Option<String> {
        std::fs::read_to_string(path)
            .ok()?
            .lines()
            .find_map(|line| {
                line.strip_prefix("Cpus_allowed_list:")
                    .map(|cpus| cpus.trim().to_owned())
            })
    }

    /// Every thread of the process, with its name.
    pub(super) fn tasks() -> Vec<(libc::pid_t, String)> {
        let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let tid = entry.file_name().to_str()?.parse::<libc::pid_t>().ok()?;
                let name = std::fs::read_to_string(entry.path().join("comm")).ok()?;
                Some((tid, name.trim_end().to_owned()))
            })
            .collect()
    }

    /// Pins the thread `tid` of this process, or the calling thread for 0, to `cpus`.
    pub(super) fn pin(tid: libc::pid_t, cpus: &[usize]) -> std::io::Result<()> {
        // SAFETY: `cpu_set_t` is an array of integers, for which all zeros is a valid value: the
        // empty set.
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        for &cpu in cpus {
            assert!(
                cpu < libc::CPU_SETSIZE as usize,
                "CPU {cpu} is beyond the set"
            );
            // SAFETY: `CPU_SET` sets bit `cpu` of `set`, which is in range (asserted above).
            unsafe { libc::CPU_SET(cpu, &mut set) };
        }
        // SAFETY: `set` is valid for reading for the size passed, and `tid` names the calling
        // thread or a thread of this process; the call only reads `set`.
        let rc =
            unsafe { libc::sched_setaffinity(tid, std::mem::size_of::<libc::cpu_set_t>(), &set) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}
