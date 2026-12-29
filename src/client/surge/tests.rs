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

/// A mapped address on the `AAAA` line is the IPv4 address it carries, so the route asks for the
/// primary IPv4 interface.
#[test]
fn a_mapped_address_is_its_ipv4_address() {
    let mapped = TWO_V4
        .replace("AAAA: (none)", "AAAA: ::ffff:192.0.2.10")
        .replace("A: 192.0.2.10, 192.0.2.11", "A: (none)");
    let address = first_address(&mapped).expect("an answer");
    assert_eq!(address, Some("192.0.2.10".parse().expect("an address")));
}

/// Surge answers a name it has no address for with a failure on stderr, so `(none)` on both lines
/// is a case the reader still handles.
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

#[cfg(target_os = "macos")]
#[tokio::test]
async fn route_cache_reuses_verified_interface_on_summary_na_for_same_family() {
    let dir = ScriptDir::new("cache-na");
    let mode = dir.0.join("mode");
    std::fs::write(&mode, "fresh").expect("write initial mode");
    let cli = dir.write_cli(
        r#"mode="$(cat "$(dirname "$0")/mode")"
case "$mode:$*" in
  "fresh:dns lookup example.com")
    printf 'Domain: example.com\nA: 192.0.2.10\nAAAA: (none)\n' ;;
  "fresh:dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n' ;;
  "na_v4:dns lookup example.com")
    printf 'Domain: example.com\nA: 192.0.2.20\nAAAA: (none)\n' ;;
  "na_v4:dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: N/A\n' ;;
  "na_v6:dns lookup example.com")
    printf 'Domain: example.com\nA: (none)\nAAAA: 2001:db8::20\n' ;;
  "na_v6:dump summary")
    printf 'Network Configuration:\n  Primary IPv6 interface: N/A\n' ;;
  "slow_summary:dns lookup example.com")
    printf 'Domain: example.com\nA: 192.0.2.30\nAAAA: (none)\n' ;;
  "slow_summary:dump summary")
    exec sleep 5 ;;
  *) exit 1 ;;
esac"#,
    );

    let cache = RouteCache::default();
    let (first, used_cache) = cache
        .route(&cli, "example.com")
        .await
        .expect("fresh lookup succeeds");
    assert_eq!(first.address, "192.0.2.10".parse::<IpAddr>().unwrap());
    assert_eq!(first.interface, "lo0");
    assert!(!used_cache);

    std::fs::write(&mode, "na_v4").expect("switch to N/A summary");
    let (merged, used_cache) = cache
        .route(&cli, "example.com")
        .await
        .expect("same-family N/A reuses cached physical interface");
    assert_eq!(merged.address, "192.0.2.20".parse::<IpAddr>().unwrap());
    assert_eq!(merged.interface, "lo0");
    assert!(used_cache);

    std::fs::write(&mode, "slow_summary").expect("switch to hanging summary");
    let started = std::time::Instant::now();
    let (merged_timeout, used_cache) = cache
        .route(&cli, "example.com")
        .await
        .expect("same-family summary timeout reuses cached physical interface");
    assert_eq!(
        merged_timeout.address,
        "192.0.2.30".parse::<IpAddr>().unwrap()
    );
    assert_eq!(merged_timeout.interface, "lo0");
    assert!(used_cache);
    assert!(
        started.elapsed() < Duration::from_millis(2800),
        "slow summary fallback took too long: {:?}",
        started.elapsed()
    );

    // An address family change must never reuse a cached interface from the other family.
    std::fs::write(&mode, "na_v6").expect("switch to IPv6 with N/A summary");
    let err = cache
        .route(&cli, "example.com")
        .await
        .err()
        .expect("cross-family N/A must fail");
    assert!(
        format!("{err:#}").contains("expected an interface name"),
        "{err:#}"
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn route_cache_falls_back_on_lookup_failure_and_slow_lookup_until_cleared() {
    let dir = ScriptDir::new("cache-fail-timeout");
    let mode = dir.0.join("mode");
    std::fs::write(&mode, "fresh").expect("write initial mode");
    let cli = dir.write_cli(
        r#"mode="$(cat "$(dirname "$0")/mode")"
case "$mode:$*" in
  "fresh:dns lookup example.com")
    printf 'Domain: example.com\nA: 192.0.2.10\nAAAA: (none)\n' ;;
  "fresh:dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n' ;;
  "fail:dns lookup example.com")
    echo "Error: [Network is not ready]" >&2; exit 1 ;;
  "fail:dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n' ;;
  "slow:dns lookup example.com")
    exec sleep 5 ;;
  "slow:dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n' ;;
  *) exit 1 ;;
esac"#,
    );

    let cache = RouteCache::default();
    let (first, used_cache) = cache
        .route(&cli, "example.com")
        .await
        .expect("fresh lookup succeeds");
    assert_eq!(first.address, "192.0.2.10".parse::<IpAddr>().unwrap());
    assert_eq!(first.interface, "lo0");
    assert!(!used_cache);

    std::fs::write(&mode, "fail").expect("switch to failing lookup");
    let (reused, used_cache) = cache
        .route(&cli, "example.com")
        .await
        .expect("failing lookup falls back to cached route");
    assert_eq!(reused.address, first.address);
    assert_eq!(reused.interface, first.interface);
    assert!(used_cache);

    std::fs::write(&mode, "slow").expect("switch to slow lookup");
    let started = std::time::Instant::now();
    let (timed_out, used_cache) = cache
        .route(&cli, "example.com")
        .await
        .expect("slow lookup falls back to cached route after 2 s");
    let elapsed = started.elapsed();
    assert_eq!(timed_out.address, first.address);
    assert_eq!(timed_out.interface, first.interface);
    assert!(used_cache);
    assert!(
        elapsed < Duration::from_millis(2800),
        "cached lookup fallback took too long: {elapsed:?}"
    );

    cache.clear();
    std::fs::write(&mode, "fail").expect("keep failing lookup");
    let err = cache
        .route(&cli, "example.com")
        .await
        .err()
        .expect("cleared cache must not mask surge-cli failure");
    assert!(
        format!("{err:#}").contains("Network is not ready"),
        "{err:#}"
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn clear_during_in_flight_lookup_prevents_stale_writeback() {
    let dir = ScriptDir::new("cache-clear-race");
    let started_flag = dir.0.join("started");
    let release_flag = dir.0.join("release");
    let mode = dir.0.join("mode");
    std::fs::write(&mode, "slow_ok").expect("write initial mode");
    let cli = dir.write_cli(
        r#"dir="$(dirname "$0")"
mode="$(cat "$dir/mode")"
case "$mode:$*" in
  "slow_ok:dns lookup example.com")
    : > "$dir/started"
    i=0
    while [ ! -e "$dir/release" ]; do
      i=$((i + 1))
      [ "$i" -ge 200 ] && exit 1
      sleep 0.01
    done
    printf 'Domain: example.com\nA: 192.0.2.44\nAAAA: (none)\n' ;;
  "slow_ok:dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n' ;;
  "fail:dns lookup example.com")
    echo "Error: [Network is not ready]" >&2; exit 1 ;;
  "fail:dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: lo0\n' ;;
  *) exit 1 ;;
esac"#,
    );

    let cache = std::sync::Arc::new(RouteCache::default());
    let cache_bg = cache.clone();
    let cli_bg = cli.clone();
    let inflight = tokio::spawn(async move { cache_bg.route(&cli_bg, "example.com").await });

    while !started_flag.exists() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cache.clear();
    std::fs::write(&release_flag, "").expect("release slow lookup");
    let (resolved, _) = inflight.await.expect("join").expect("in-flight lookup ok");
    assert_eq!(resolved.address, "192.0.2.44".parse::<IpAddr>().unwrap());

    // Because `clear()` ran after the in-flight lookup started, its generation fence must have
    // blocked writing `192.0.2.44` into the cache.
    std::fs::write(&mode, "fail").expect("switch to failing lookup");
    assert!(
        cache.route(&cli, "example.com").await.is_err(),
        "stale pre-clear lookup must not repopulate RouteCache"
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn route_cache_ignores_stale_interface_that_no_longer_exists() {
    let dir = ScriptDir::new("cache-stale-iface");
    let mode = dir.0.join("mode");
    std::fs::write(&mode, "fresh").expect("write initial mode");
    let cli = dir.write_cli(
        r#"mode="$(cat "$(dirname "$0")/mode")"
case "$mode:$*" in
  "fresh:dns lookup example.com")
    printf 'Domain: example.com\nA: 192.0.2.10\nAAAA: (none)\n' ;;
  "fresh:dump summary")
    printf 'Network Configuration:\n  Primary IPv4 interface: nonexistent99\n' ;;
  "fail:dns lookup example.com")
    echo "Error: [Network is not ready]" >&2; exit 1 ;;
  "fail:dump summary")
    echo "Error: summary failed" >&2; exit 1 ;;
  *) exit 1 ;;
esac"#,
    );

    let cache = RouteCache::default();
    let (first, used_cache) = cache
        .route(&cli, "example.com")
        .await
        .expect("fresh lookup returns parsed interface");
    assert_eq!(first.interface, "nonexistent99");
    assert!(!used_cache);

    std::fs::write(&mode, "fail").expect("switch to failing lookup");
    let err = cache
        .route(&cli, "example.com")
        .await
        .err()
        .expect("unusable cached interface must not mask surge-cli failure");
    assert!(
        format!("{err:#}").contains("Network is not ready"),
        "{err:#}"
    );
}
