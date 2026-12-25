//! The shipped systemd unit: the address families and the hardening it carries.

use super::*;

// ---------------------------------------------------------------------------
// The unit allows the address families libc name resolution needs
// ---------------------------------------------------------------------------

/// The unit must let libc resolution open every address family it may need.
///
/// `RestrictAddressFamilies=AF_INET AF_INET6` covered the sockets volto opens itself and nothing
/// else. The own-address check is one of those: it binds an AF_INET or AF_INET6 socket and needs
/// neither extra family. Every build also sends READY=1 and WATCHDOG=1 on an AF_UNIX datagram
/// socket, so a unit without AF_UNIX fails every start at `TimeoutStartSec`. In a glibc build
/// getaddrinfo resolves through NSS modules, and on a host whose nsswitch.conf names `resolve` or
/// `myhostname` those modules open AF_UNIX and AF_NETLINK sockets. A denied family can fail the
/// lookup and the tunnel with it. The static musl release binary has no NSS, but one unit serves
/// both builds. The unit is the only place that restriction is expressed.
#[test]
fn the_unit_allows_the_address_families_name_resolution_needs() {
    // systemd applies a later `RestrictAddressFamilies=` line on top of the first, so there is
    // exactly one.
    let directives = unit_directives();
    let lines: Vec<&str> = directives
        .iter()
        .filter_map(|line| line.strip_prefix("RestrictAddressFamilies="))
        .collect();
    let [line] = lines[..] else {
        panic!("script/masque.service must restrict address families on one line: {lines:?}");
    };

    let families: Vec<&str> = line.split_whitespace().collect();
    for family in ["AF_INET", "AF_INET6", "AF_UNIX", "AF_NETLINK"] {
        assert!(
            families.contains(&family),
            "the unit must allow {family}, or readiness or name resolution can fail; it \
             allows {families:?}"
        );
    }
    // And nothing else: each further family is one more kind of socket the sandbox lets a
    // compromised server open.
    let mut allowed = families.clone();
    allowed.sort_unstable();
    assert_eq!(
        allowed,
        ["AF_INET", "AF_INET6", "AF_NETLINK", "AF_UNIX"],
        "the unit allows an address family that neither volto nor name resolution \
         needs: {families:?}"
    );
}

/// The directives `script/masque.service` sets, one `Key=value` per entry, from the lines that are
/// not comments.
fn unit_directives() -> Vec<String> {
    read_text(&repo_root().join("script/masque.service"))
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with('['))
        .map(str::to_owned)
        .collect()
}

/// The unit carries the hardening the binary tolerates and none of the directives that break it;
/// the reason for each directive is beside it in `script/masque.service`.
#[test]
fn the_unit_carries_the_safe_hardening_and_nothing_that_breaks_the_binary() {
    let directives = unit_directives();

    // systemd keeps the last assignment of a single-valued key, so each of these is judged by its
    // last line. The table is every single-valued directive of the unit's [Service] section that
    // limits the server or decides how it is stopped; the sandbox lines are here one by one because
    // nothing at run time fails when one of them goes.
    for (key, expected) in [
        // Not `notify-reload`: it changes how `systemctl reload` reaches the server, and the server
        // implements none of it (D124).
        ("Type", "notify"),
        ("TimeoutStartSec", "15"),
        ("WatchdogSec", "60"),
        ("Restart", "on-failure"),
        // The signal the server drains on.
        ("KillSignal", "SIGTERM"),
        ("UMask", "0077"),
        ("ProcSubset", "pid"),
        ("RemoveIPC", "yes"),
        ("PrivateIPC", "yes"),
        ("ProtectSystem", "strict"),
        ("ProtectProc", "invisible"),
        ("User", "volto"),
        ("Group", "volto"),
        ("SystemCallErrorNumber", "EPERM"),
        ("NoNewPrivileges", "yes"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectKernelModules", "yes"),
        ("ProtectKernelLogs", "yes"),
        ("ProtectControlGroups", "yes"),
        ("ProtectClock", "yes"),
        ("ProtectHostname", "yes"),
        ("RestrictNamespaces", "yes"),
        ("RestrictRealtime", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("LockPersonality", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("SystemCallArchitectures", "native"),
    ] {
        let last = directives
            .iter()
            .rev()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='));
        assert_eq!(
            last,
            Some(expected),
            "the last {key}= in script/masque.service must be {expected}: {directives:#?}"
        );
    }

    // A list-valued key accumulates its lines, and an empty assignment resets it, so each expected
    // line is there and no reset is.
    for expected in [
        "AmbientCapabilities=CAP_NET_BIND_SERVICE",
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
        "RestartForceExitStatus=SIGHUP",
        "RestartPreventExitStatus=78",
        "ExecReload=/bin/kill -HUP $MAINPID",
        "SystemCallFilter=@system-service",
        "SystemCallFilter=~@resources",
        "SystemCallFilter=~@privileged ~@keyring",
    ] {
        assert!(
            directives.iter().any(|line| line == expected),
            "script/masque.service must set {expected}: {directives:#?}"
        );
        let reset = &expected[..=expected.find('=').expect("a key")];
        assert!(
            !directives.iter().any(|line| line == reset),
            "script/masque.service must not reset {reset}: {directives:#?}"
        );
    }

    for absent in [
        "ReadOnlyPaths=",
        "ReadWritePaths=",
        "DynamicUser=",
        "PrivateUsers=",
        "PrivateNetwork=",
        "IPAddressDeny=",
        "SocketBindDeny=",
        // `Type=notify` makes it `main`; `all` would let any process of the unit report readiness
        // for the server.
        "NotifyAccess=",
        // A watchdog timeout is systemd's default SIGABRT, and whether it leaves a core file is the
        // host's setting, not the unit's (D124).
        "WatchdogSignal=",
        "LimitCORE=",
    ] {
        assert!(
            !directives.iter().any(|line| line.starts_with(absent)),
            "script/masque.service must not set {absent}: {directives:#?}"
        );
    }

    // systemd takes the default action from the first `SystemCallFilter=` line. If that line is a
    // `~` list, every call it does not name is allowed, and the `@system-service` line after it
    // only removes names from the deny list: the filter is gone.
    let filters: Vec<&String> = directives
        .iter()
        .filter(|line| line.starts_with("SystemCallFilter="))
        .collect();
    assert_eq!(
        filters.first().map(|line| line.as_str()),
        Some("SystemCallFilter=@system-service"),
        "the first SystemCallFilter= line must be the allow list, or the unit allows \
         every call: {filters:?}"
    );
}

/// The status the unit does not restart after is the binary's `EX_CONFIG`, the status of a start
/// refused by a file, and the only one the unit names.
///
/// A unit that named another number would restart a server whose file can never load every
/// `RestartSec=`, which is what the line exists to stop. One that named 1 would leave a server down
/// after a failure that clears on its own, such as an address not yet configured at boot.
/// `tests/it_cli/` holds the binary to 78 for a refused file and to 1 otherwise.
#[test]
fn the_unit_does_not_restart_after_the_status_of_a_refused_file() {
    let main = read_text(&repo_root().join("src/bin/volto/main.rs"));
    let declared: Vec<&str> = main
        .lines()
        .filter_map(|line| {
            line.strip_prefix("const EX_CONFIG: u8 = ")?
                .strip_suffix(';')
        })
        .collect();
    assert_eq!(
        declared,
        ["78"],
        "src/bin/volto/main.rs must declare `const EX_CONFIG: u8 = 78;` once"
    );

    let directives = unit_directives();
    let prevented: Vec<&str> = directives
        .iter()
        .filter_map(|line| line.strip_prefix("RestartPreventExitStatus="))
        .collect();
    assert_eq!(
        prevented, declared,
        "script/masque.service must prevent a restart after EX_CONFIG and after nothing else"
    );
}
