//! What `bauta` asks Surge when the server's address is a host name.
//!
//! `bauta` resolves no name itself. Surge already resolves the name for its own policies, and on
//! the same machine its command line program answers without a password. So each connection attempt
//! runs that program twice and keeps nothing: `dns lookup` for the name's addresses, then
//! `dump summary` for the primary interface of the chosen address's family.
//!
//! Both answers are read in the program's text form, which needs no JSON parser, and only the text
//! form of `dump summary` names a primary interface for each family. Text that does not read as
//! expected is an error that says what was expected.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Stdio;
use std::str::FromStr;

use anyhow::{Context as _, Result, ensure};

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
pub(super) async fn route(cli: &Path, name: &str) -> Result<Route> {
    let lookup = run(cli, &["dns", "lookup", name]).await?;
    let address =
        first_address(&lookup)?.with_context(|| format!("Surge has no address for {name}"))?;
    let summary = run(cli, &["dump", "summary"]).await?;
    let interface = primary_interface(&summary, address.is_ipv6())?;
    Ok(Route { address, interface })
}

/// Runs the program at `cli` with `args` and returns what it printed.
///
/// The child is killed when the returned future is dropped, which is what happens when the
/// attempt's deadline passes.
async fn run(cli: &Path, args: &[&str]) -> Result<String> {
    let command = format!("{} {}", cli.display(), args.join(" "));
    let output = tokio::process::Command::new(cli)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .with_context(|| format!("cannot run surge.cli = {}", cli.display()))?;
    ensure!(
        output.status.success(),
        "`{command}` failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8(output.stdout)
        .with_context(|| format!("`{command}` printed text that is not UTF-8"))
}

/// The address `bauta` connects to, from what `dns lookup` printed, or `None` when Surge listed no
/// address. An IPv4-mapped address becomes the IPv4 address it carries, as in `server.address`.
fn first_address(text: &str) -> Result<Option<IpAddr>> {
    let v4 = addresses::<Ipv4Addr>(text, "A")?;
    let v6 = addresses::<Ipv6Addr>(text, "AAAA")?;
    Ok(v4
        .first()
        .map(|&a| a.into())
        .or(v6.first().map(Ipv6Addr::to_canonical)))
}

/// The addresses on the line `record: `, which lists them separated by `, `, or says `(none)`.
fn addresses<T: FromStr>(text: &str, record: &str) -> Result<Vec<T>> {
    let label = format!("{record}: ");
    let list = text
        .lines()
        .find_map(|line| line.strip_prefix(&label))
        .with_context(|| format!("expected a line `{label}` from `dns lookup`"))?;
    if list == "(none)" {
        return Ok(Vec::new());
    }
    list.split(", ")
        .map(|item| item.parse().ok())
        .collect::<Option<_>>()
        .with_context(|| {
            format!("expected addresses separated by `, ` or `(none)` after `{label}`, and found {list:?}")
        })
}

/// The primary interface of IPv6 or of IPv4, from what `dump summary` printed.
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
}
