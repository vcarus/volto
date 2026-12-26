//! What `bauta` asks Surge when the server's address is a host name.
//!
//! `bauta` resolves no name itself. Surge already resolves the name for its own policies, and on
//! the same machine its command line program answers without a password. Each connection attempt
//! runs `dns lookup` for the name's addresses and `dump summary` for the primary interface of each
//! family at the same time, keeping nothing between attempts. `dump summary` takes no input from
//! `dns lookup`, so running both together hides the summary's startup and query time behind DNS.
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
#[cfg(target_os = "macos")]
use std::time::Duration;

use anyhow::Result;
#[cfg(any(target_os = "macos", test))]
use anyhow::{Context as _, ensure};

/// How long to wait for `dns lookup` to fail after `dump summary` fails, so an outage reports the
/// lookup failure instead of racing between the two commands.
#[cfg(target_os = "macos")]
const LOOKUP_FAILURE_GRACE: Duration = Duration::from_millis(250);

/// Where Surge says the server is.
pub(super) struct Route {
    /// The address to connect to.
    pub(super) address: IpAddr,
    /// The name of the interface to send through, such as `en0`.
    pub(super) interface: String,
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
mod tests {
    use super::*;

    /// `dns lookup` of a name with two IPv4 addresses, as Surge printed it on 2026-12-04, with
    /// documentation addresses.
    const TWO_V4: &str = "Domain: example.com\n\
                          A: 192.0.2.10, 192.0.2.11\n\
                          AAAA: (none)\n\
                          Server: quic://192.0.2.53\n\
                          Path: example.com -> 192.0.2.10, 192.0.2.11\n\
                          Duration: 93.19 ms\n\
                          Expires in: 300.0 s\n";

    /// `dump summary` as Surge printed it on 2026-12-04, cut to its first section, with
    /// documentation addresses.
    const SUMMARY: &str = "Available interfaces:\n\
                           \n\
                           Network Configuration:\n  \
                             Primary interface type: Wi-Fi\n  \
                             Primary IPv4 interface: en0\n  \
                             Primary IPv4 address: 192.0.2.24\n  \
                             Default IPv4 router: 192.0.2.1\n  \
                             Primary IPv6 interface: en1\n  \
                             Primary IPv6 address: 2001:db8::24\n";

    #[test]
    fn the_first_ipv4_address_is_taken() {
        assert_eq!(
            first_address(TWO_V4).expect("an answer"),
            Some("192.0.2.10".parse().expect("an address"))
        );
        let one = TWO_V4.replace("A: 192.0.2.10, 192.0.2.11", "A: 192.0.2.12");
        assert_eq!(
            first_address(&one).expect("an answer"),
            Some("192.0.2.12".parse().expect("an address"))
        );
    }

    /// Not seen from Surge, whose answers held no IPv6 address on the dev host: the `AAAA` line is
    /// taken to list addresses as the `A` line does.
    #[test]
    fn an_ipv6_address_is_taken_only_without_an_ipv4_one() {
        let both = TWO_V4.replace("AAAA: (none)", "AAAA: 2001:db8::10, 2001:db8::11");
        assert_eq!(
            first_address(&both).expect("an answer"),
            Some("192.0.2.10".parse().expect("an address"))
        );
        let v6 = both.replace("A: 192.0.2.10, 192.0.2.11", "A: (none)");
        assert_eq!(
            first_address(&v6).expect("an answer"),
            Some("2001:db8::10".parse().expect("an address"))
        );
    }

    /// A mapped address on the `AAAA` line is the IPv4 address it carries, so the route asks for
    /// the primary IPv4 interface.
    #[test]
    fn a_mapped_address_is_its_ipv4_address() {
        let mapped = TWO_V4
            .replace("AAAA: (none)", "AAAA: ::ffff:192.0.2.10")
            .replace("A: 192.0.2.10, 192.0.2.11", "A: (none)");
        let address = first_address(&mapped).expect("an answer");
        assert_eq!(address, Some("192.0.2.10".parse().expect("an address")));
    }

    /// Surge answers a name it has no address for with a failure on stderr, so `(none)` on both
    /// lines is a case the reader still handles.
    #[test]
    fn no_address_is_none() {
        let none = TWO_V4.replace("A: 192.0.2.10, 192.0.2.11", "A: (none)");
        assert_eq!(first_address(&none).expect("an answer"), None);
    }

    #[test]
    fn an_answer_that_does_not_read_is_an_error() {
        for (text, expected) in [
            ("", "expected a line `A: `"),
            ("A: (none)\n", "expected a line `AAAA: `"),
            (
                "A: 192.0.2.10,192.0.2.11\nAAAA: (none)\n",
                "separated by `, `",
            ),
            ("A: 2001:db8::10\nAAAA: (none)\n", "separated by `, `"),
            ("A: 192.0.2.10, bad\nAAAA: (none)\n", "separated by `, `"),
            ("A: (none)\nAAAA: 192.0.2.10\n", "separated by `, `"),
            ("A: \nAAAA: (none)\n", "separated by `, `"),
        ] {
            let error = format!("{:#}", first_address(text).expect_err(text));
            assert!(error.contains(expected), "{text:?}: {error}");
        }
    }

    #[test]
    fn the_interface_of_the_addresss_family_is_taken() {
        assert_eq!(
            primary_interface(SUMMARY, false).expect("an interface"),
            "en0"
        );
        assert_eq!(
            primary_interface(SUMMARY, true).expect("an interface"),
            "en1"
        );
        let cellular = SUMMARY.replace("IPv4 interface: en0", "IPv4 interface: pdp_ip0");
        assert_eq!(
            primary_interface(&cellular, false).expect("cellular interface"),
            "pdp_ip0"
        );
    }

    #[test]
    fn a_summary_without_an_interface_is_an_error() {
        let error = format!(
            "{:#}",
            primary_interface("Network Configuration:\n", false).expect_err("no line")
        );
        assert!(
            error.contains("expected a line `Primary IPv4 interface: `"),
            "{error}"
        );

        for value in ["", "N/A", "en0 en1"] {
            let text = SUMMARY.replace("IPv4 interface: en0", &format!("IPv4 interface: {value}"));
            let error = format!("{:#}", primary_interface(&text, false).expect_err(value));
            assert!(
                error.contains("expected an interface name"),
                "{value:?}: {error}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    struct ScriptDir(std::path::PathBuf);

    #[cfg(target_os = "macos")]
    impl ScriptDir {
        fn new(tag: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("volto-surge-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn write_cli(&self, body: &str) -> std::path::PathBuf {
            use std::os::unix::fs::PermissionsExt as _;

            let path = self.0.join("surge-cli");
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write fake cli");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fake cli");
            path
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for ScriptDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn lookup_and_summary_run_at_once() {
        let dir = ScriptDir::new("parallel");
        std::fs::write(dir.0.join("lookup.txt"), TWO_V4).expect("write lookup fixture");
        std::fs::write(dir.0.join("summary.txt"), SUMMARY).expect("write summary fixture");
        let cli = dir.write_cli(
            r#"dir="$(dirname "$0")"
case "$*" in
  "dns lookup example.com")
    : > "$dir/in-lookup"
    i=0
    while [ ! -e "$dir/in-summary" ]; do
      i=$((i + 1))
      [ "$i" -ge 100 ] && { echo "timed out waiting for summary" >&2; exit 1; }
      sleep 0.02
    done
    cat "$dir/lookup.txt"
    ;;
  "dump summary")
    : > "$dir/in-summary"
    i=0
    while [ ! -e "$dir/in-lookup" ]; do
      i=$((i + 1))
      [ "$i" -ge 100 ] && { echo "timed out waiting for lookup" >&2; exit 1; }
      sleep 0.02
    done
    cat "$dir/summary.txt"
    ;;
  *) exit 1 ;;
esac"#,
        );

        let result = route(&cli, "example.com").await.expect("concurrent route");
        assert_eq!(result.address, "192.0.2.10".parse::<IpAddr>().unwrap());
        assert_eq!(result.interface, "en0");
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn lookup_error_takes_precedence_when_both_commands_fail() {
        let dir = ScriptDir::new("both-fail");
        let cli = dir.write_cli(
            r#"case "$*" in
  "dump summary") echo "Error: summary failed" >&2; exit 1 ;;
  "dns lookup example.com") sleep 0.04; echo "Error: Surge is not running" >&2; exit 1 ;;
  *) exit 1 ;;
esac"#,
        );

        let error = format!(
            "{:#}",
            route(&cli, "example.com").await.err().expect("route fails")
        );
        assert!(error.contains("dns lookup example.com` failed"), "{error}");
        assert!(error.contains("Error: Surge is not running"), "{error}");
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn failing_lookup_aborts_a_hanging_summary_without_waiting() {
        let dir = ScriptDir::new("hang-summary");
        let cli = dir.write_cli(
            r#"case "$*" in
  "dns lookup example.com") echo "Error: lookup failed" >&2; exit 1 ;;
  "dump summary") exec sleep 30 ;;
  *) exit 1 ;;
esac"#,
        );

        // Well below the 30 s `sleep` so a `route` that waits for `dump summary` still fails, and
        // wide enough for two `/bin/sh` spawns under full-suite parallel load on macOS.
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            route(&cli, "example.com"),
        )
        .await
        .expect("route did not wait for hanging summary");
        let error = format!("{:#}", outcome.err().expect("route fails"));
        assert!(error.contains("dns lookup example.com` failed"), "{error}");
        assert!(error.contains("Error: lookup failed"), "{error}");
    }

    #[test]
    fn format_command_joins_cli_and_args() {
        assert_eq!(
            format_command(
                Path::new("/usr/local/bin/surge-cli"),
                &["dns", "lookup", "example.com"]
            ),
            "/usr/local/bin/surge-cli dns lookup example.com"
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn non_utf8_stdout_reports_formatted_command() {
        let dir = ScriptDir::new("non-utf8");
        let cli = dir.write_cli(
            r#"case "$*" in
  "dns lookup example.com") printf '\377\376\n' ;;
  "dump summary") printf 'Network Configuration:\n  Primary IPv4 interface: en0\n' ;;
  *) exit 1 ;;
esac"#,
        );

        let error = format!(
            "{:#}",
            route(&cli, "example.com").await.err().expect("route fails")
        );
        let expected = format!(
            "`{} dns lookup example.com` printed text that is not UTF-8",
            cli.display()
        );
        assert!(error.contains(&expected), "{error}");
    }
}
