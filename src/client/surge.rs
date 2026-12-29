//! What `bauta` asks Surge when the server's address is a host name.
//!
//! `bauta` resolves no name itself. Surge already resolves the name for its own policies, and on
//! the same machine its command line program answers without a password. Each connection attempt
//! runs `dns lookup` for the name's addresses and `dump summary` for the primary interface of each
//! family at the same time. `dump summary` takes no input from `dns lookup`, so running both
//! together hides the summary's startup and query time behind DNS. [`RouteCache`] keeps only the
//! last verified `(address, interface)` pair as a fallback when a later lookup fails, reports
//! `N/A`, or exceeds [`CACHED_LOOKUP_TIMEOUT`] while that physical interface still exists on the
//! host (D139).
//!
//! Both answers are read in the program's text form, which needs no JSON parser, and only the text
//! form of `dump summary` names a primary interface for each family. Text that does not read as
//! expected is an error that says what was expected.

use std::net::IpAddr;
#[cfg(any(target_os = "macos", test))]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Stdio;
#[cfg(any(target_os = "macos", test))]
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};
#[cfg(target_os = "macos")]
use std::time::Duration;

use anyhow::Result;
#[cfg(any(target_os = "macos", test))]
use anyhow::{Context as _, ensure};

/// How long to wait for `dns lookup` to fail after `dump summary` fails, so an outage reports the
/// lookup failure instead of racing between the two commands.
#[cfg(target_os = "macos")]
const LOOKUP_FAILURE_GRACE: Duration = Duration::from_millis(250);

/// Bound on a warm-cache lookup before falling back to the verified cached route: more than four
/// times the measured 473 ms live DoQ cache-miss RTT, cutting 3 s off 5 s post-wake DoQ hangs
/// (D139).
#[cfg(target_os = "macos")]
const CACHED_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Where Surge says the server is.
#[derive(Clone)]
pub(super) struct Route {
    /// The address to connect to.
    pub(super) address: IpAddr,
    /// The name of the interface to send through, such as `en0`.
    pub(super) interface: String,
}

/// Last verified Surge route held as a fallback for transient lookup failures (D139).
///
/// Under Surge Enhanced Mode, an unbound socket to an external relay IP routes into `utun` and
/// loops back into Surge. This cache therefore reuses a physical interface name only while
/// [`crate::quic::interface_index`] still resolves it on the host and never falls back to an
/// unbound route.
#[derive(Default)]
pub(super) struct RouteCache(Mutex<(u64, Option<Route>)>);

impl RouteCache {
    /// Drops any cached route and advances the generation counter so an in-flight lookup started
    /// before a `SIGHUP` reload or handshake failure cannot repopulate the cleared cache.
    pub(super) fn clear(&self) {
        let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        guard.0 = guard.0.wrapping_add(1);
        guard.1 = None;
    }

    /// Resolves `name` via `cli`, returning the route and whether the cached route contributed.
    #[cfg(target_os = "macos")]
    pub(super) async fn route(&self, cli: &Path, name: &str) -> Result<(Route, bool)> {
        let (generation, cached) = {
            let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let generation = guard.0;
            let cached = match guard.1.as_ref() {
                Some(prev) if interface_usable(&prev.interface) => Some(prev.clone()),
                Some(_) => {
                    guard.1 = None;
                    None
                }
                None => None,
            };
            (generation, cached)
        };
        let (resolved, used_cache) = match cached {
            None => (route(cli, name).await?, false),
            Some(prev) => route_with_cache(cli, name, prev).await?,
        };
        let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.0 == generation {
            guard.1 = Some(resolved.clone());
        }
        Ok((resolved, used_cache))
    }

    /// Resolves `name` via `cli`; Surge route lookup is supported on macOS only.
    #[cfg(not(target_os = "macos"))]
    pub(super) async fn route(&self, cli: &Path, name: &str) -> Result<(Route, bool)> {
        let fresh = route(cli, name).await?;
        Ok((fresh, false))
    }
}

/// Whether `interface` still resolves to a non-zero kernel index on this host.
#[cfg(target_os = "macos")]
fn interface_usable(interface: &str) -> bool {
    crate::quic::interface_index(interface).is_ok()
}

/// Runs `dns lookup` and `dump summary` concurrently under [`CACHED_LOOKUP_TIMEOUT`], falling back
/// to `prev` when DNS fails or times out, or merging a fresh same-family IP with `prev.interface`
/// when `dump summary` transiently fails, times out, or prints `N/A`.
#[cfg(target_os = "macos")]
async fn route_with_cache(cli: &Path, name: &str, prev: Route) -> Result<(Route, bool)> {
    let deadline = tokio::time::Instant::now() + CACHED_LOOKUP_TIMEOUT;
    let lookup_args = ["dns", "lookup", name];
    let summary_args = ["dump", "summary"];
    let Ok(lookup_child) = spawn(cli, &lookup_args) else {
        return Ok((prev, true));
    };
    let summary_child = spawn(cli, &summary_args);

    let lookup = finish(cli, &lookup_args, lookup_child);
    let summary = async {
        match summary_child {
            Ok(child) => finish(cli, &summary_args, child).await,
            Err(err) => Err(err),
        }
    };
    let timeout = tokio::time::sleep_until(deadline);
    tokio::pin!(lookup, summary, timeout);

    let mut summary_result: Option<Result<String>> = None;
    let lookup_result = loop {
        tokio::select! {
            biased;
            res = &mut lookup => break Some(res),
            res = &mut summary, if summary_result.is_none() => {
                summary_result = Some(res);
            }
            () = &mut timeout => break None,
        }
    };

    let Some(Ok(lookup_out)) = lookup_result else {
        return Ok((prev, true));
    };
    let Ok(Some(address)) = first_address(&lookup_out) else {
        return Ok((prev, true));
    };

    let summary_result = match summary_result {
        Some(res) => res,
        None => tokio::select! {
            biased;
            res = &mut summary => res,
            () = &mut timeout => Err(anyhow::anyhow!(
                "`{}` did not finish within {} s",
                format_command(cli, &summary_args),
                CACHED_LOOKUP_TIMEOUT.as_secs()
            )),
        },
    };
    match summary_result.and_then(|out| primary_interface(&out, address.is_ipv6())) {
        Ok(interface) => Ok((Route { address, interface }, false)),
        Err(summary_err) => {
            if address.is_ipv6() == prev.address.is_ipv6() {
                Ok((
                    Route {
                        address,
                        interface: prev.interface,
                    },
                    true,
                ))
            } else {
                Err(summary_err)
            }
        }
    }
}

/// Asks the program at `cli` for the address of `name` and for the interface to reach it through.
///
/// The address is the first IPv4 one, or the first IPv6 one when there is no IPv4 one. That order
/// is ours, chosen because it is predictable.
///
/// `dns lookup` is spawned first so a missing or non-executable `cli` fails once without starting a
/// second child. When both commands fail together (for example, when Surge is not running), the
/// `dns lookup` failure takes precedence within [`LOOKUP_FAILURE_GRACE`] so callers see a stable
/// error.
#[cfg(target_os = "macos")]
pub(super) async fn route(cli: &Path, name: &str) -> Result<Route> {
    let lookup_args = ["dns", "lookup", name];
    let summary_args = ["dump", "summary"];
    let lookup = spawn(cli, &lookup_args)?;
    let summary = spawn(cli, &summary_args)?;

    let lookup = finish(cli, &lookup_args, lookup);
    let summary = finish(cli, &summary_args, summary);
    tokio::pin!(lookup, summary);

    let (lookup, summary) = tokio::select! {
        biased;
        res = &mut lookup => {
            let lookup = res?;
            let summary = summary.await?;
            (lookup, summary)
        }
        res = &mut summary => match res {
            Ok(summary) => (lookup.await?, summary),
            Err(summary_err) => {
                if let Ok(Err(lookup_err)) =
                    tokio::time::timeout(LOOKUP_FAILURE_GRACE, &mut lookup).await
                {
                    return Err(lookup_err);
                }
                return Err(summary_err);
            }
        }
    };

    let address =
        first_address(&lookup)?.with_context(|| format!("Surge has no address for {name}"))?;
    let interface = primary_interface(&summary, address.is_ipv6())?;
    Ok(Route { address, interface })
}

#[cfg(not(target_os = "macos"))]
pub(super) async fn route(_cli: &Path, _name: &str) -> Result<Route> {
    anyhow::bail!("Surge route lookup is supported on macOS only")
}

/// Formats `cli` and `args` for error messages only on failure, avoiding heap allocations on the
/// healthy path.
#[cfg(any(target_os = "macos", test))]
fn format_command(cli: &Path, args: &[&str]) -> String {
    format!("{} {}", cli.display(), args.join(" "))
}

/// Starts `cli` with `args` and piped output.
///
/// `kill_on_drop` terminates the child if the caller drops the future on a sibling failure or when
/// the attempt's deadline passes.
#[cfg(target_os = "macos")]
fn spawn(cli: &Path, args: &[&str]) -> Result<tokio::process::Child> {
    tokio::process::Command::new(cli)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("cannot run surge.cli = {}", cli.display()))
}

/// Waits for a spawned `cli` child to exit and returns its UTF-8 stdout.
#[cfg(target_os = "macos")]
async fn finish(cli: &Path, args: &[&str], child: tokio::process::Child) -> Result<String> {
    let output = child
        .wait_with_output()
        .await
        .with_context(|| format!("cannot run surge.cli = {}", cli.display()))?;
    ensure!(
        output.status.success(),
        "`{}` failed ({}): {}",
        format_command(cli, args),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8(output.stdout).with_context(|| {
        format!(
            "`{}` printed text that is not UTF-8",
            format_command(cli, args)
        )
    })
}

/// The address `bauta` connects to, from what `dns lookup` printed, or `None` when Surge listed no
/// address. An IPv4-mapped address becomes the IPv4 address it carries, as in `server.address`.
#[cfg(any(target_os = "macos", test))]
fn first_address(text: &str) -> Result<Option<IpAddr>> {
    let v4 = first_record::<Ipv4Addr>(text, "A: ")?;
    let v6 = first_record::<Ipv6Addr>(text, "AAAA: ")?;
    Ok(v4.map(IpAddr::V4).or_else(|| v6.map(|a| a.to_canonical())))
}

/// The first address on the line starting with `prefix`, validating every `, `-separated entry (or
/// `(none)`) without allocating a label or address vector.
#[cfg(any(target_os = "macos", test))]
fn first_record<T: FromStr>(text: &str, prefix: &str) -> Result<Option<T>> {
    let list = text
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .with_context(|| format!("expected a line `{prefix}` from `dns lookup`"))?;
    if list == "(none)" {
        return Ok(None);
    }
    let mut first = None;
    for item in list.split(", ") {
        let parsed = item.parse::<T>().ok().with_context(|| {
            format!(
                "expected addresses separated by `, ` or `(none)` after `{prefix}`, and found {list:?}"
            )
        })?;
        if first.is_none() {
            first = Some(parsed);
        }
    }
    Ok(first)
}

/// The primary interface of IPv6 or of IPv4, from what `dump summary` printed.
#[cfg(any(target_os = "macos", test))]
fn primary_interface(text: &str, ipv6: bool) -> Result<String> {
    let label = if ipv6 {
        "Primary IPv6 interface: "
    } else {
        "Primary IPv4 interface: "
    };
    let name = text
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(label))
        .with_context(|| format!("expected a line `{label}` from `dump summary`"))?
        .trim();
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
        "expected an interface name after `{label}` from `dump summary`, and found {name:?}"
    );
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests;
