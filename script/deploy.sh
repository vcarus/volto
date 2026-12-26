#!/usr/bin/env bash
#
# Deploy or update volto from a GitHub release.
#
# What a run does on a bare host, on an installed host and on a host that is
# already current, and every option, are in the usage text below (--help) and in
# docs/deployment.md. The reason for each step is in the comment beside it: the
# config check at check_config_with, the rollback at put_back, the lock at
# acquire_lock, the ownership of /etc/volto at converge_ownership.
#
# A release is trusted for one reason: its SHA256SUMS carries a signature made
# with the release key, whose public half is RELEASE_SIGNER below, or, while a
# change of key is under way, with the key that is replacing it,
# RELEASE_SIGNER_NEXT. The checksum only ties the tarball to that signed list.
# What the signature does and does not vouch for:
# docs/deployment.md#the-release-signature
#
# --allow-unsigned installs a release from before FIRST_SIGNED_VERSION, whose
# SHA256SUMS.sig is absent, and needs --tag, so the timer never does it. A
# signature that is present and wrong is refused either way. The installed copy
# of this script is never replaced from an unsigned release, because the copy
# such a release carries verifies nothing.
#
# --dry-run is the test seam, in the spirit of install-selfsigned.sh's
# --print-config: it skips the preflight, prints the convergence decision it
# would act on and stops before touching anything. Together with
# VOLTO_DEPLOY_ROOT, which prefixes every install path, and
# VOLTO_DEPLOY_CANDIDATE, which names a binary to check the config against
# instead of downloading one, that puts the convergence check, refresh_self
# under a piped bootstrap and the config check within reach of
# tests/it_installer/deploy/, with no root, no systemd and no network.

# `-E` so the ERR trap the update block arms is inherited by functions;
# nothing else in this script installs one.
set -eEuo pipefail

# --- defaults ----------------------------------------------------------------

REPO="${REPO:-vcarus/volto}"
TAG="${TAG:-}" # empty means: resolve the latest release

# Empty in every real run, so the paths below are the absolute ones; a test sets
# it to a temporary directory to relocate the whole install.
ROOT="${VOLTO_DEPLOY_ROOT:-}"

# The binary whose verdict on the config decides whether the install proceeds.
# Empty in every real run until the release has been unpacked, when it becomes
# the binary out of the verified tarball; a --dry-run test names one here
# instead, since a dry run downloads nothing.
CANDIDATE="${VOLTO_DEPLOY_CANDIDATE:-}"

BIN="$ROOT/usr/local/bin/volto"
SELF_INSTALLED="$ROOT/usr/local/sbin/volto-deploy"
CONF_DIR="$ROOT/etc/volto"
CONF="$CONF_DIR/config.toml"
SERVICE_NAME=volto
UNIT="$ROOT/etc/systemd/system/$SERVICE_NAME.service"
TIMER_NAME=volto-deploy
TIMER_SERVICE="$ROOT/etc/systemd/system/$TIMER_NAME.service"
TIMER_UNIT="$ROOT/etc/systemd/system/$TIMER_NAME.timer"
# Held for the whole of a real run, so a run started by hand and one started by
# the timer cannot interleave. /run is a tmpfs, emptied at boot.
LOCK="$ROOT/run/volto-deploy.lock"
LOCK_DIR=""
TMP=""
ENABLE_TIMER=0
DRY_RUN=0
FORCE=0
ALLOW_UNSIGNED=0

# The public half of the release key, in OpenSSH form. Every release's
# SHA256SUMS is signed with the private half, under the namespace below. This
# line and the next are the only trust anchors: the installed copy of this
# script is owned by root, and a new key reaches a host inside a release the
# old key signed.
RELEASE_SIGNER='ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBEyetWeS5D8UZVaS1bRjdMYCmPZWljVsT1lQpJ5EOB07qgNTbR0T85mHb7rIwHZHY7hbb64SQTEwjnY2ptGUNHxfGbX1ZEhGmL3Py6Mf9gsp5d3I3/gjkpLj21VLdFAvqg=='
# The key that is replacing RELEASE_SIGNER, or empty when no change is under
# way. Its signature is accepted as RELEASE_SIGNER's is. A change of key takes
# two releases. The first is signed with RELEASE_SIGNER and names the new key
# here, so a host that installs it trusts both. The second is signed with the
# new key and names it as RELEASE_SIGNER. A host that skips the first cannot
# verify the second and installs the first by --tag.
RELEASE_SIGNER_NEXT=''
# The sshsig namespace, which keeps a signature made for anything else (a git
# commit, a login) from being presented as a release signature.
SIGN_NAMESPACE=volto-release
# The first release whose SHA256SUMS is signed. --allow-unsigned applies to the
# releases before it and to no other, so a release that should carry a
# signature cannot be installed without one by removing the signature and
# naming the flag.
FIRST_SIGNED_VERSION=1.4.0
# Set by --verify-signature: the two files to check, instead of deploying.
VERIFY_ONLY=0
VERIFY_SUMS=""
VERIFY_SIG=""
# Set when no release was named and the latest one was looked up, which is what
# the timer does. Such a run never installs a release older than the one that
# is installed.
TAG_WAS_RESOLVED=0
# Set once the release being installed has had its signature verified. Only
# then does this script replace its installed copy from the release.
RELEASE_IS_SIGNED=0
SIGNED_BY=""
INSTALL_ARGS=()
# The options among INSTALL_ARGS, without their values, which the installer of
# the release is asked about before it is run.
INSTALL_OPTIONS=()
INTERACTIVE=0
# The first-install password, from -w or the environment. It reaches the
# installer through that call's environment, never through its arguments:
# /proc/<pid>/cmdline is readable by every local user, /proc/<pid>/environ only
# by the process's owner.
PASSWORD="${PASSWORD:-}"

usage() {
    cat <<'USAGE'
Usage: sudo script/deploy.sh [options]

Fetches a volto release from GitHub, verifies its signature and checksum and
installs it. The signature is over SHA256SUMS, made with the release key this
script carries the public half of; a release without a valid one is refused. On
a host without an existing install this runs the bundled self-signed installer
(install-selfsigned.sh) for the full first-time setup; on a host that already
runs volto only the binary and the systemd unit are refreshed and the service
is restarted, keeping the previous binary for automatic rollback. When the
installed version already matches the release and the config and unit are in
place, nothing is touched. That check is the version string and nothing else,
so a binary that reports the wanted version is left alone even when its bytes
are not the release's; --force (with --tag) is how such a binary is replaced.

Before the binary is swapped the new one is asked whether it can load
/etc/volto/config.toml (volto --check-config); if it cannot, nothing is
installed and the running service is left alone. A release too old to know
that flag is not checked, only warned about.

Options:
  -t, --tag vX.Y.Z     deploy this release instead of the latest one (this is
                       also how you roll back). Without it the latest release
                       is installed, unless it is older than the installed
                       one, which is refused
      --enable-timer   install and start a systemd timer that re-runs this
                       script daily, keeping the host on the newest release
      --dry-run        print the decision this run would act on and stop;
                       needs --tag, downloads nothing, changes nothing
      --force          install the release even when the installed version
                       already matches it; needs --tag, keeps the rollback
                       guard, and rewrites neither the config nor the
                       certificate
      --allow-unsigned install a release that carries no SHA256SUMS.sig, which
                       is every release from before releases were signed and
                       no later one; needs --tag, and a signature that is
                       present must still be valid. The installed copy of
                       this script is not replaced from such a release
      --verify-signature SUMS SIG
                       check that SIG is the release key's signature over the
                       file SUMS, then stop; needs neither root nor network
  -s, --sni NAME       first install only: passed to install-selfsigned.sh.
                       Without it and without SNI the installer asks for the
                       name: among the questions of --interactive, and
                       otherwise on stdin when that is a terminal, as in a
                       run of this script from a file. A piped run without
                       --interactive is not asked
  -p, --port PORT      first install only: passed to install-selfsigned.sh
  -u, --username NAME  first install only: passed to install-selfsigned.sh
  -e, --ech-public-name NAME
                       first install only: passed to install-selfsigned.sh,
                       which then sets up Encrypted Client Hello too. The
                       installer of a release up to v1.8.7 does not know the
                       option and refuses it
      --require-ech, --sni-gate, --ml-dsa, --obfuscation-key
                       first install only: passed to install-selfsigned.sh,
                       which then also requires ECH, turns on the SNI gate,
                       generates an ML-DSA certificate, or generates an
                       obfuscation key and prints a bauta configuration file
                       (install-selfsigned.sh --help says more). The installer
                       of a release up to v2.3.1 does not know these options,
                       and this script then stops before it installs anything
      --fec            first install only: passed to install-selfsigned.sh,
                       which then also turns on forward error correction for
                       bauta. Needs --obfuscation-key. The installer of a
                       release up to v2.7.0 does not know the option, and
                       this script then stops before it installs anything
      --session-auth   first install only: passed to install-selfsigned.sh,
                       which then also turns on session authentication for
                       bauta. The installer of a release up to v2.9.2 does not
                       know the option, and this script then stops before it
                       installs anything
  -i, --interactive    on a first install, ask whether to enable the timer
                       unless --enable-timer was given, and pass the option to
                       install-selfsigned.sh, which asks for every choice the
                       options and the environment left open and asks before
                       it writes anything. The questions go through the
                       terminal, so they work under curl | bash. On an
                       installed host it asks nothing. The installer of a
                       release up to v2.3.1 does not know the option either
  -w, --password PASS  first install only: passed to install-selfsigned.sh in
                       its environment. On this command line every local user
                       can read it while the run lasts, and sudo records the
                       command line in its log; leave it out to have one
                       generated, or export PASSWORD in a root shell
  -h, --help           show this help

REPO and TAG can also be given as environment variables, as can the
install-selfsigned.sh variables (SNI, PORT, USERNAME, PASSWORD,
ECH_PUBLIC_NAME, ML_DSA, OBFUSCATION_KEY, FEC, SESSION_AUTH, SNI_GATE,
REQUIRE_ECH) on a
first install. VOLTO_DEPLOY_ROOT prefixes every install path (/usr/local/bin,
/etc/volto, /etc/systemd/system) and VOLTO_DEPLOY_CANDIDATE names the binary
the config check runs; both exist for --dry-run tests. VOLTO_TTY names a file
--interactive reads its answers from and appends its questions to in place of
/dev/tty, and exists for the tests too.

Re-running is safe: the version check turns a run with nothing new into a
no-op, and the first-install path inherits install-selfsigned.sh's guarantees
(an existing config file, certificate or user is kept as it is). --force is the
one way to get past that no-op.

Exit status: 0 on success, 75 when the latest-release lookup or a download
failed, before any change to the binary, config or units, and 1 on every other
failure. A failed lookup or download is a 75 whatever the cause: no answer, an
error from the server, or a file the server says is not there. The exception
is a 404 for SHA256SUMS.sig, which says that the release is unsigned; that
release is refused with 1, unless --allow-unsigned and --tag name a release
before 1.4.0, which is then installed without a signature check. The timer's
service runs again 10 minutes after a 75, at most 6 runs in 3 hours.
USAGE
}

die() {
    echo "error: $*" >&2
    exit 1
}

# The status of a run whose latest-release lookup or download failed:
# EX_TEMPFAIL of sysexits.h. The timer's service runs again after this status
# and after no other (RestartForceExitStatus=), so it is used only before the
# first change to the binary, the config and the units. converge_ownership runs
# before it on every real run, and a retried run finds that work done. Most such
# failures are an outage that a later run can be free of. A file the server
# says is not there is run again as well, and the start limit ends those runs.
# The one exception is a 404 for the signature, which says that the release is
# unsigned.
TEMPORARY_FAILURE=75

die_temporary() {
    echo "error: $*" >&2
    exit "$TEMPORARY_FAILURE"
}

note() {
    echo "  $*"
}

# Puts the previous binary and unit back, reloads systemd, runs `systemctl $1`
# on the service, and ends the run. Every rollback path of the update calls it.
#
# The ERR trap over the swap window calls it with `start`. Before the health
# check the service is normally still running the release it was running, or
# systemd is bringing it back under Restart=on-failure, and `start` does nothing
# to an active unit, so the old process keeps serving its tunnels. When the
# restart itself failed after stopping the unit, `start` brings it up on the
# restored files. The health check calls it with `restart`, because the release
# that failed is what is running or being restarted. daemon-reload comes first
# in both: without it systemd runs the service from the unit it parsed last,
# which is the one being rolled back. `|| true` on both, so a failed reload or
# start does not hide the failure `die` reports.
#
# A second argument `interrupted` means a signal ended the run inside the swap
# window. The signal traps there call it with `start` until the restart is
# issued and with `restart` from then on: systemd finishes a restart job whose
# systemctl is gone, so the process it brings up may be the new release.
#
# The first line ignores INT, TERM, HUP and PIPE until the run ends, and the
# commands it runs inherit that. A second Ctrl-C, or the HUP and TERM that
# follow a dropped session or a stop of the timer's service, then cannot cut
# the rollback short. A write to a terminal or a pipe that is gone fails
# instead of killing the shell, and every write here comes after the files are
# back.
#
# The binary and the unit go back together. A unit's .prev without a binary's,
# from a host that had no executable binary, is not restored: it would put the
# new binary under the old unit and report a rollback that did not happen.
put_back() {
    trap '' INT TERM HUP PIPE
    trap - ERR
    local restored=""

    rm -f "$BIN.new" "$UNIT.new"
    if [ -f "$BIN.prev" ] && install -m 0755 "$BIN.prev" "$BIN.new" && mv -f "$BIN.new" "$BIN"; then
        restored="binary"
        if [ -f "$UNIT.prev" ] && install -m 0644 "$UNIT.prev" "$UNIT.new" && mv -f "$UNIT.new" "$UNIT"; then
            restored="binary and unit"
        fi
    fi
    if [ -n "$restored" ] || [ "$1" = start ]; then
        systemctl daemon-reload || true
        systemctl "$1" "$SERVICE_NAME" || true
    fi

    if [ "${2:-}" = interrupted ]; then
        [ -n "$restored" ] ||
            die "the run was interrupted while installing volto $VERSION and there was nothing to restore -- see: journalctl -u $SERVICE_NAME -e"
        die "the run was interrupted while installing volto $VERSION; restored the previous $restored -- see: journalctl -u $SERVICE_NAME -e"
    fi
    if [ "$1" = start ]; then
        [ -n "$restored" ] ||
            die "installing volto $VERSION failed and there was nothing to restore -- see: journalctl -u $SERVICE_NAME -e"
        die "installing volto $VERSION failed; restored the previous $restored -- see: journalctl -u $SERVICE_NAME -e"
    fi
    [ -n "$restored" ] ||
        die "volto $VERSION failed to start and there is no previous binary to roll back to -- see: journalctl -u $SERVICE_NAME -e"
    die "volto $VERSION failed to start; rolled the $restored back to ${INSTALLED:-the previous release} -- see: journalctl -u $SERVICE_NAME -e"
}

# Removes what this run created outside the install: the download directory and
# the fallback lock. The EXIT trap, set once the lock is held.
cleanup() {
    [ -z "$TMP" ] || rm -rf "$TMP"
    [ -z "$LOCK_DIR" ] || rm -rf "$LOCK_DIR"
}

# Takes the lock, or ends the run when another run holds it.
#
# Without it two runs inside the same few seconds, one from `sudo volto-deploy`
# and one from the timer, copy each other's new binary into .prev and can end
# with one release's binary under the other's unit. systemd starts no second
# volto-deploy.service, but a run by hand is not that service.
#
# flock(1) holds the lock on an open descriptor, so the kernel releases it when
# the run ends however it ends. Where flock is missing, mkdir is the atomic
# step instead: the directory holds the pid of the run that made it, and a
# directory whose run no longer exists is taken over. An empty pid file counts
# as held, since it is what a run that has made the directory and not yet
# written its pid leaves, and so does a pid file that is not a number.
#
# The takeover is made under a second mkdir lock, $LOCK.takeover: the pid is
# read again under it, and the stale directory is replaced and the new pid
# written before it is released. Without it two runs that both found the same
# dead pid could both remove and re-create $LOCK.d, the second removing the
# first one's fresh lock, and both would go on. What remains possible: a run
# killed while it holds $LOCK.takeover leaves it behind, and every later
# takeover is refused until it is removed by hand (the message names it); and
# a dead run's pid reused by a live process keeps the lock held, as before.
acquire_lock() {
    local holder

    [ -d "${LOCK%/*}" ] || die "there is no directory ${LOCK%/*} to hold the lock $LOCK"
    if command -v flock >/dev/null 2>&1; then
        exec 9>"$LOCK" || die "could not open the lock file $LOCK"
        flock -n 9 || die "another run of this script holds $LOCK -- wait for it to finish"
        return 0
    fi
    if mkdir "$LOCK.d" 2>/dev/null; then
        LOCK_DIR="$LOCK.d"
        echo "$$" >"$LOCK_DIR/pid"
        return 0
    fi
    holder="$(cat "$LOCK.d/pid" 2>/dev/null || true)"
    case "$holder" in ''|*[!0-9]*) holder="" ;; esac
    if [ -z "$holder" ] || kill -0 "$holder" 2>/dev/null; then
        die "another run of this script holds $LOCK.d -- wait for it to finish, or remove the directory if no run is active"
    fi
    mkdir "$LOCK.takeover" 2>/dev/null ||
        die "another run of this script is taking over $LOCK.d -- wait for it to finish, or remove $LOCK.takeover if no run is active"
    holder="$(cat "$LOCK.d/pid" 2>/dev/null || true)"
    case "$holder" in ''|*[!0-9]*) holder="" ;; esac
    if [ -d "$LOCK.d" ] && { [ -z "$holder" ] || kill -0 "$holder" 2>/dev/null; }; then
        rm -rf "$LOCK.takeover"
        die "another run of this script took $LOCK.d first -- wait for it to finish"
    fi
    rm -rf "$LOCK.d"
    if ! mkdir "$LOCK.d" 2>/dev/null; then
        rm -rf "$LOCK.takeover"
        die "another run of this script took $LOCK.d first -- wait for it to finish"
    fi
    LOCK_DIR="$LOCK.d"
    echo "$$" >"$LOCK_DIR/pid"
    rm -rf "$LOCK.takeover"
}

# True when the file $3 is a signature over the file $2 made by the key $1.
#
# `ssh-keygen -Y verify` reads the message on standard input and takes the
# trusted keys from an allowed-signers file, so one is written for the single
# key and removed again. The principal is a label that the file and the call
# must agree on; it names nobody. Everything ssh-keygen prints is dropped: the
# callers say what was being verified, which its own message does not.
signature_is_valid() {
    local signer="$1" sums="$2" sig="$3" allowed status=0

    if [ -n "${TMP:-}" ]; then
        allowed="$(mktemp "$TMP/allowed-signers.XXXXXX")"
    else
        allowed="$(mktemp)"
    fi
    printf 'release namespaces="%s" %s\n' "$SIGN_NAMESPACE" "$signer" >"$allowed"
    ssh-keygen -Y verify -f "$allowed" -I release -n "$SIGN_NAMESPACE" \
        -s "$sig" <"$sums" >/dev/null 2>&1 || status=$?
    rm -f "$allowed"
    return "$status"
}

# True when the file $2 is a signature over the file $1 made by RELEASE_SIGNER
# or, while a change of key is under way, by RELEASE_SIGNER_NEXT. Sets SIGNED_BY
# to `current` or `next`.
release_signature_is_valid() {
    SIGNED_BY=""
    if signature_is_valid "$RELEASE_SIGNER" "$1" "$2"; then
        SIGNED_BY=current
    elif [ -n "$RELEASE_SIGNER_NEXT" ] && signature_is_valid "$RELEASE_SIGNER_NEXT" "$1" "$2"; then
        SIGNED_BY=next
    else
        return 1
    fi
}

# Verifies the downloaded release in $TMP: the signature over SHA256SUMS, then
# the archive $NAME.tar.gz against the one line of that list that names it.
# Ends the run on any failure. Sets RELEASE_IS_SIGNED when a signature was
# verified.
#
# The signature comes first, because it is what makes the list worth reading.
# SHA256SUMS.sig is in $TMP when its download succeeded, and absent when the
# server answered 404. No HTTP status is trusted for more than that: a release
# without the file is refused here, and every other failed download ended the
# run before this function.
#
# The list is then read by this function and not by `sha256sum --check`. That
# tool's idea of a valid line differs between implementations: GNU accepts a
# line that starts with a backslash or a space, and another implementation
# skips the same line and reports success. A list that one tool checked when it
# was signed and another tool reads here could then name an archive nobody
# checked. So every line must be exactly 64 lowercase hex digits, two spaces and
# an archive name, exactly one line must name this archive, and the digest is
# compared as text.
verify_release() {
    local LC_ALL=C
    local line expected actual

    if [ -f "$TMP/SHA256SUMS.sig" ]; then
        release_signature_is_valid "$TMP/SHA256SUMS" "$TMP/SHA256SUMS.sig" ||
            die "SHA256SUMS in $TAG is not signed by the release key -- refusing to install it"
        RELEASE_IS_SIGNED=1
        note "SHA256SUMS is signed by the release key"
        [ "$SIGNED_BY" = current ] ||
            note "the signature is by RELEASE_SIGNER_NEXT, the key that is replacing the release key"
    elif [ "$ALLOW_UNSIGNED" -eq 1 ]; then
        note "$TAG carries no SHA256SUMS.sig; continuing because --allow-unsigned was given"
    else
        die "$TAG carries no SHA256SUMS.sig -- refusing to install an unsigned release"
    fi

    # A NUL byte is dropped by `read` and kept by awk, so the two readers below
    # would see different lines. No list this project signs contains one.
    [ "$(tr -d '\000' <"$TMP/SHA256SUMS" | wc -c)" -eq "$(wc -c <"$TMP/SHA256SUMS")" ] ||
        die "SHA256SUMS in $TAG contains a NUL byte -- refusing to install it"

    while IFS= read -r line || [ -n "$line" ]; do
        [[ "$line" =~ ^[0-9a-f]{64}\ \ volto-[0-9A-Za-z._-]+\.tar\.gz$ ]] ||
            die "SHA256SUMS in $TAG has a line that is not a checksum and an archive name -- refusing to install it"
    done <"$TMP/SHA256SUMS"

    expected="$(awk -v file="$NAME.tar.gz" 'substr($0, 67) == file { print substr($0, 1, 64) }' "$TMP/SHA256SUMS")"
    [ -n "$expected" ] || die "SHA256SUMS in $TAG does not list $NAME.tar.gz"
    [ "${#expected}" -eq 64 ] ||
        die "SHA256SUMS in $TAG lists $NAME.tar.gz more than once -- refusing to install it"

    actual="$(sha256sum <"$TMP/$NAME.tar.gz")" || die "could not compute the checksum of $NAME.tar.gz"
    [ "${actual:0:64}" = "$expected" ] ||
        die "checksum mismatch for $NAME.tar.gz -- refusing to install it"
    note "checksum verified against SHA256SUMS"
}

# Ends the run when it was not told which release to install and the latest one
# is older than the one installed.
#
# "Latest" is a mark on the release page, and whoever controls that page can
# move it to an older release. Every older release from 1.4.0 on carries a valid
# signature, so the signature does not stop this: without the refusal a host
# could be moved back to a release with a known defect. Going back is a
# decision made at the host, with --tag. The run fails rather than passing
# quietly, so the timer's unit shows that the release page and the host
# disagree.
refuse_automatic_downgrade() {
    [ "$TAG_WAS_RESOLVED" -eq 1 ] || return 0
    is_older_version "$VERSION" "$INSTALLED" || return 0
    die "the latest release is $TAG and this host runs $INSTALLED -- refusing to go back without being told to; check the releases page before anything else, since a rollback is only ever made by naming the release with --tag"
}

# True when version $1 is strictly older than version $2, comparing the dotted
# numeric fields left to right.
#
# Anything that is not plain dotted digits answers false, which covers the two
# cases that matter: no install yet, so INSTALLED is empty, and a binary whose
# --version could not be read. An advisory drawn from a comparison that cannot
# be trusted is worse than no advisory.
is_older_version() {
    case "$1" in ''|*[!0-9.]*) return 1 ;; esac
    case "$2" in ''|*[!0-9.]*) return 1 ;; esac

    local a b i x y
    local IFS=.
    # shellcheck disable=SC2206  # splitting on IFS is exactly the point here
    a=($1)
    # shellcheck disable=SC2206
    b=($2)

    for i in 0 1 2; do
        x="${a[$i]:-0}"
        y="${b[$i]:-0}"
        [ "$x" -eq "$y" ] || { [ "$x" -lt "$y" ]; return; }
    done
    return 1
}

# >>> mirrored RUST_LOG reader (deploy.sh <-> install-selfsigned.sh) >>>
# Reads the RUST_LOG the $SERVICE_NAME unit starts the service with, so that the
# config check can be run with it: the service reads RUST_LOG at startup and
# refuses a value that turns its own log lines off, and this script's own
# environment is not the unit's. Sets UNIT_RUST_LOG to the value and
# UNIT_RUST_LOG_STATE to `found`, `none`, or `unreadable`: the unit sets a value
# this function cannot read safely, and the check then runs without one.
#
# systemd's order is followed (systemd.exec(5)): the Environment= assignments
# as `systemctl show` lists them, the last one winning, then the files
# EnvironmentFile= names, in order, whose assignments override Environment=.
# `systemctl show -p Environment --value` prints the assignments as
# space-separated KEY=value words and puts a word that needs it in double
# quotes with systemd's own escaping. That is not shell syntax, and nothing
# here evaluates it: only an unquoted RUST_LOG=value word is read, and a quoted
# RUST_LOG word, a backslash anywhere in the output, or a quote in the value is
# `unreadable`. An environment file is read line by line the same way: a
# RUST_LOG= line, with its value in plain text or inside one pair of quotes
# with no quote or backslash in it.
#
# Not covered: RUST_LOG from systemd's manager environment (DefaultEnvironment=,
# `systemctl set-environment`) through PassEnvironment=, UnsetEnvironment=, a
# specifier such as %h or a $VAR reference in the value, and an environment
# file that ExecStartPre= writes.
UNIT_RUST_LOG=""
UNIT_RUST_LOG_STATE=none
read_unit_rust_log() {
    local shown word value quotes in_quote=0 files listed path entry key
    local -a words=()

    UNIT_RUST_LOG=""
    UNIT_RUST_LOG_STATE=none

    shown="$(systemctl show -p Environment --value "$SERVICE_NAME" 2>/dev/null)" || shown=""
    case "$shown" in
        *RUST_LOG=*\\* | *\\*RUST_LOG=*) UNIT_RUST_LOG_STATE=unreadable ;;
        *RUST_LOG=*)
            read -r -a words <<<"$shown"
            for word in "${words[@]}"; do
                if [ "$in_quote" -eq 0 ]; then
                    case "$word" in
                        RUST_LOG=*\"* | RUST_LOG=*\'* | \"RUST_LOG=*)
                            UNIT_RUST_LOG=""
                            UNIT_RUST_LOG_STATE=unreadable
                            ;;
                        RUST_LOG=*)
                            UNIT_RUST_LOG="${word#RUST_LOG=}"
                            UNIT_RUST_LOG_STATE=found
                            ;;
                    esac
                fi
                # A word inside a quoted assignment is not an assignment.
                quotes="${word//[^\"]/}"
                [ $((${#quotes} % 2)) -eq 0 ] || in_quote=$((1 - in_quote))
            done
            ;;
    esac

    files="$(systemctl show -p EnvironmentFiles --value "$SERVICE_NAME" 2>/dev/null)" || files=""
    while IFS= read -r listed; do
        # Each line is "PATH (ignore_errors=yes|no)".
        path="${listed% (ignore_errors=*}"
        [ -n "$path" ] && [ -r "$path" ] || continue
        while IFS= read -r entry || [ -n "$entry" ]; do
            case "$entry" in
                *=*) ;;
                *) continue ;;
            esac
            key="${entry%%=*}"
            key="${key#"${key%%[![:space:]]*}"}"
            key="${key%"${key##*[![:space:]]}"}"
            [ "$key" = RUST_LOG ] || continue
            value="${entry#*=}"
            value="${value#"${value%%[![:space:]]*}"}"
            value="${value%"${value##*[![:space:]]}"}"
            case "$value" in
                \"*\") value="${value#\"}"; value="${value%\"}" ;;
                \'*\') value="${value#\'}"; value="${value%\'}" ;;
            esac
            case "$value" in
                *\"* | *\'* | *\\*)
                    UNIT_RUST_LOG=""
                    UNIT_RUST_LOG_STATE=unreadable
                    ;;
                *)
                    UNIT_RUST_LOG="$value"
                    UNIT_RUST_LOG_STATE=found
                    ;;
            esac
        done <"$path"
    done <<<"$files"
}

# Runs `$1 --check-config --config $2` with the unit's RUST_LOG as
# read_unit_rust_log left it, exported for this one command, and without
# RUST_LOG when the unit sets none or one that could not be read: the service
# does not inherit this script's environment, so neither does its check.
#
# Without JOURNAL_STREAM as well. systemd sets it when this script's output goes
# to the journal, as under the timer, and volto takes the variable alone as the
# cue to put a "<N>" priority before each line. The check's output is captured
# and printed by the caller, so it would carry the prefix as text.
check_config_as_the_unit() {
    (
        unset JOURNAL_STREAM
        if [ "$UNIT_RUST_LOG_STATE" = found ]; then
            RUST_LOG="$UNIT_RUST_LOG" "$1" --check-config --config "$2"
        else
            unset RUST_LOG
            "$1" --check-config --config "$2"
        fi
    )
}
# <<< mirrored RUST_LOG reader (deploy.sh <-> install-selfsigned.sh) <<<

# >>> mirrored terminal questions (deploy.sh <-> install-selfsigned.sh) >>>
# The questions of --interactive go through the terminal and not through stdin
# and stdout: under `curl ... | sudo bash` stdin is this script. VOLTO_TTY
# names a file to use in its place, and exists for the tests: they write the
# answers into it, and the questions are appended after them.
TERMINAL="${VOLTO_TTY:-/dev/tty}"
ANSWER=""
PROBLEM=""

# Opens the terminal: descriptor 3 reads the answers and descriptor 4 writes
# the questions. Ends the run when there is no terminal to open, which is the
# case under cloud-init, CI and a session without one.
open_terminal() {
    # shellcheck disable=SC2094  # Reads from the start, appends at the end.
    { exec 3<"$TERMINAL" 4>>"$TERMINAL"; } 2>/dev/null ||
        die "--interactive needs a terminal, and $TERMINAL cannot be opened -- give the choices as options instead (--help lists them)"
}

# Writes the line $1, unless it is empty, and the question $2 with the default
# $3 in brackets, then reads the answer into ANSWER. An empty answer is the
# default: $4 when there is a fourth argument, $3 otherwise, and with a
# fourth argument an answer equal to $3 is the default too. An empty $3 shows
# no brackets, for a question with no default. With -s before the arguments
# the answer is not echoed.
ask() {
    local silent=0
    if [ "$1" = -s ]; then
        silent=1
        shift
    fi
    [ -z "$1" ] || printf '\n%s\n' "$1" >&4
    if [ -n "$3" ]; then
        printf '%s [%s]: ' "$2" "$3" >&4
    else
        printf '%s: ' "$2" >&4
    fi
    if [ "$silent" -eq 1 ]; then
        IFS= read -r -s -u 3 ANSWER || die "the terminal closed before the question was answered"
        # The Enter that ended the answer was not echoed either.
        printf '\n' >&4
    else
        IFS= read -r -u 3 ANSWER || die "the terminal closed before the question was answered"
    fi
    # With a fourth argument the word in brackets names the default and is no
    # value of its own, so typing that word is the same as Enter.
    if [ -z "$ANSWER" ] || { [ $# -ge 4 ] && [ "$ANSWER" = "$3" ]; }; then
        ANSWER="${4-$3}"
    fi
}

# Writes PROBLEM, the reason a check gave for refusing an answer, before the
# question is asked again. A question is asked in a loop of the form
# `until ask ... && check_x "$ANSWER"; do show_problem; done`, where a check
# takes the answer as $1 and returns 1 with PROBLEM set when it refuses it.
show_problem() {
    printf '%s\n' "$PROBLEM" >&4
}

# Accepts yes or no, and leaves 1 or 0 in ANSWER.
check_yes_no() {
    case "$1" in
        [Yy] | [Yy][Ee][Ss]) ANSWER=1 ;;
        [Nn] | [Nn][Oo]) ANSWER=0 ;;
        *) PROBLEM="answer yes or no"; return 1 ;;
    esac
}
# <<< mirrored terminal questions (deploy.sh <-> install-selfsigned.sh) <<<

# Refuses the install when the binary in $1 cannot load this host's config.
#
# A binary older than a key in the file refuses the whole file and does not
# start, and nothing rewrites the config (docs/configuration.md#version-compatibility).
# So the question is asked before the swap: afterwards the service is down and
# the guard below has restored the release the operator was trying to leave.
#
# The candidate is run rather than inspected, which costs no trust that was not
# already spent: the release's signature and the archive's checksum have been
# verified by the time we get here, and the next thing that happens to it
# either way is being installed and started as root.
#
# Whether the candidate can be asked at all is settled by looking for the flag
# in its own --help, not by running it and reading the failure. A volto from
# before the flag existed answers an unknown argument with clap's usage error,
# and taking that for "your configuration is broken" would refuse every rollback
# to a release older than this one -- the exact opposite of the point. The help
# text goes into a variable rather than through a pipe to grep, because `grep -q`
# closes the pipe on its first match and `set -o pipefail` would then report the
# producer's SIGPIPE as a failure.
#
# A candidate that cannot be asked leaves the run exactly as it was before any
# of this existed: the downgrade advisory above is what the operator gets.
#
# A candidate the shell cannot execute at all is not one of those. The shell
# answers it with 126 (the kernel refused the file, as it refuses a binary
# built for another architecture, or the interpreter it names is missing) or
# 127, and no volto exits with either on --help, which clap answers with 0.
# Installed, it would fail its start and be rolled back with the service down
# in between, so it is refused here, before anything is swapped.
#
# The check runs with the RUST_LOG the unit gives the service
# (read_unit_rust_log), because a value the candidate refuses at startup would
# otherwise pass here, be swapped in, fail to start and be rolled back, on
# every timer run.
check_config_with() {
    local binary="$1" help output status=0

    help="$("$binary" --help 2>&1)" || status=$?
    case "$status" in
        0) ;;
        126 | 127)
            {
                echo "==> volto $VERSION cannot be executed on this host"
                echo "$help"
                note "nothing was installed; the $SERVICE_NAME service still runs ${INSTALLED:-what it had}"
            } >&2
            die "refusing to install volto $VERSION: its binary cannot be executed here"
            ;;
        *) help="" ;;
    esac
    case "$help" in
        *--check-config*) ;;
        *)
            note "volto $VERSION predates --check-config, so it cannot be asked whether it"
            note "can load $CONF; the advisory above is all there is"
            return 0
            ;;
    esac

    read_unit_rust_log
    case "$UNIT_RUST_LOG_STATE" in
        found) note "asking with the RUST_LOG the $SERVICE_NAME unit sets: $UNIT_RUST_LOG" ;;
        unreadable) note "the $SERVICE_NAME unit's RUST_LOG was not checked: systemd's quoting of it cannot be read safely here" ;;
    esac
    if output="$(check_config_as_the_unit "$binary" "$CONF" 2>&1)"; then
        note "$CONF loads on volto $VERSION"
        return 0
    fi

    # Everything about the refusal, on stderr, where a failing run's output is
    # read from -- including the candidate's own message, which names the file,
    # the line and the column but not the key (a parse error redacts every
    # quoted segment, because the same message can quote a password).
    {
        echo "==> volto $VERSION cannot load $CONF"
        echo "$output"
        note "nothing was installed; the $SERVICE_NAME service still runs ${INSTALLED:-what it had}"
        note "the position above names the line to comment out in $CONF"
        note "(docs/configuration.md, version compatibility, says which key arrived when)"
        if [ "$UNIT_RUST_LOG_STATE" = found ]; then
            note "a refusal that names RUST_LOG is the $SERVICE_NAME unit's RUST_LOG=$UNIT_RUST_LOG,"
            note "not $CONF: change it in the unit's drop-in (docs/deployment.md, RUST_LOG)"
        fi
    } >&2
    die "refusing to install volto $VERSION over a config it cannot load"
}

# Moves /etc/volto to the layout install-selfsigned.sh now writes: the
# directory root:volto 0750, and each file the service user owned root:volto
# with the group allowed to read it. Releases before that layout made the
# directory and its files the service user's, and root then wrote, renamed and
# chowned by name inside a directory that user could change.
#
# The directory goes first: once root owns it, the service user can add,
# rename or remove nothing in it, so the list the loop reads stays true while
# the loop runs. Only regular files with one link are moved. A symbolic link,
# or a second name of a file elsewhere, is left as it is and named, because
# chown and chmod would act on what it points at. Files root already owns are
# not touched, which is what makes a second run a no-op. The service reads
# every file either way: through its owner before, through its group after.
converge_ownership() {
    local uid file moved=0 kept

    [ -d "$CONF_DIR" ] || return 0
    uid="$(id -u volto 2>/dev/null)" || return 0
    [ -n "$uid" ] || return 0

    if [ -n "$(find "$CONF_DIR" -maxdepth 0 -user "$uid")" ]; then
        chown root:volto "$CONF_DIR"
        chmod 0750 "$CONF_DIR"
        moved=1
    fi
    while IFS= read -r -d '' file; do
        chmod g+r,g-w,o-w "$file"
        chown -h root:volto "$file"
        moved=1
    done < <(find "$CONF_DIR" -mindepth 1 -maxdepth 1 -type f -user "$uid" -links 1 -print0)

    [ "$moved" -eq 0 ] || note "moved $CONF_DIR and the files in it from the volto user to root:volto"
    kept="$(find "$CONF_DIR" -mindepth 1 -maxdepth 1 -user "$uid" ! \( -type f -links 1 \))"
    [ -z "$kept" ] || note "left to the volto user, since each is not a regular file with one link: ${kept//$'\n'/ }"
}

# --- arguments ---------------------------------------------------------------

ARGUMENT_COUNT=$#

while [ $# -gt 0 ]; do
    case "$1" in
        -t|--tag)       [ $# -ge 2 ] || die "$1 needs a value"; TAG="$2"; shift 2 ;;
        --enable-timer) ENABLE_TIMER=1; shift ;;
        --dry-run)      DRY_RUN=1; shift ;;
        --force)        FORCE=1; shift ;;
        --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
        --verify-signature)
                        [ $# -ge 3 ] || die "$1 needs two values: SUMS and SIG"
                        VERIFY_ONLY=1; VERIFY_SUMS="$2"; VERIFY_SIG="$3"; shift 3 ;;
        -s|--sni|-p|--port|-u|--username|-e|--ech-public-name)
                        [ $# -ge 2 ] || die "$1 needs a value"
                        INSTALL_ARGS+=("$1" "$2"); INSTALL_OPTIONS+=("$1"); shift 2 ;;
        --require-ech|--sni-gate|--ml-dsa|--obfuscation-key|--fec|--session-auth)
                        INSTALL_ARGS+=("$1"); INSTALL_OPTIONS+=("$1"); shift ;;
        -i|--interactive)
                        INTERACTIVE=1; INSTALL_ARGS+=("$1"); INSTALL_OPTIONS+=("$1"); shift ;;
        -w|--password)  [ $# -ge 2 ] || die "$1 needs a value"; PASSWORD="$2"; shift 2 ;;
        -h|--help)      usage; exit 0 ;;
        *)              usage >&2; die "unknown option: $1" ;;
    esac
done

# Asked here rather than beside the --dry-run check below, so the answer does
# not depend on the host: a forced run on a dev machine is refused for the
# reason it is actually wrong, and not by the root check in front of it.
if [ "$FORCE" -eq 1 ] && [ -z "$TAG" ]; then
    die "--force needs --tag: reinstalling means putting one named release's bytes on this host"
fi

if [ "$ALLOW_UNSIGNED" -eq 1 ] && [ -z "$TAG" ]; then
    die "--allow-unsigned needs --tag: an unsigned release is installed by name, never as the latest one"
fi

# --- verify only -------------------------------------------------------------

# The same function the install path calls, on two files somebody already has.
# It is how the release is checked before it is published, and how a test
# reaches the verification without root or the network. VOLTO_DEPLOY_SIGNER
# replaces RELEASE_SIGNER and RELEASE_SIGNER_NEXT here and nowhere else: the
# install path below reads those two lines and no variable, so the environment
# cannot change which key a host trusts.
if [ "$VERIFY_ONLY" -eq 1 ]; then
    [ "$ARGUMENT_COUNT" -eq 3 ] ||
        die "--verify-signature takes two files and no other option: it checks a signature and deploys nothing"
    command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen is required"
    [ -f "$VERIFY_SUMS" ] || die "no such file: $VERIFY_SUMS"
    [ -f "$VERIFY_SIG" ] || die "no such file: $VERIFY_SIG"
    if [ -n "${VOLTO_DEPLOY_SIGNER:-}" ]; then
        signature_is_valid "$VOLTO_DEPLOY_SIGNER" "$VERIFY_SUMS" "$VERIFY_SIG"
    else
        release_signature_is_valid "$VERIFY_SUMS" "$VERIFY_SIG"
    fi ||
        die "$VERIFY_SIG is not the release key's signature over $VERIFY_SUMS"
    echo "signature verified: $VERIFY_SIG over $VERIFY_SUMS"
    exit 0
fi

# --- preflight ---------------------------------------------------------------

# A dry run neither installs nor downloads, so none of this applies to it -- and
# demanding it would put the decision logic out of reach of every dev host.
if [ "$DRY_RUN" -eq 0 ]; then
    [ "$(id -u)" -eq 0 ] || die "must run as root (try: sudo $0)"
    [ "$(uname -s)" = Linux ] ||
        die "this script deploys releases to a Linux host; on a dev machine build with cargo instead"
    command -v systemctl >/dev/null 2>&1 || die "systemd is required"
    for tool in curl tar sha256sum ssh-keygen; do
        command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
    done

    case "$(uname -m)" in
        x86_64)        TARGET=x86_64-unknown-linux-musl ;;
        aarch64|arm64) TARGET=aarch64-unknown-linux-musl ;;
        *)             die "no release build for this architecture: $(uname -m)" ;;
    esac

    # Before the first network call and the first change. A dry run and
    # --verify-signature change nothing and take no lock.
    trap cleanup EXIT
    acquire_lock
fi

# The three numbers of a release's tag. --tag also takes a pre-release suffix
# after them, as SemVer writes it.
TAG_NUMBERS='v[0-9]+\.[0-9]+\.[0-9]+'
if [ -n "$TAG" ]; then
    [[ "$TAG" =~ ^$TAG_NUMBERS(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] ||
        die "--tag expects the tag name as on the releases page, e.g. v0.1.0"
elif [ "$DRY_RUN" -eq 1 ]; then
    die "--dry-run needs --tag: resolving the latest release would need the network"
else
    # The /releases/latest redirect carries the tag; following it with HEAD asks
    # GitHub for one URL instead of an API call, so there is no rate limit to
    # think about on a timer.
    location="$(curl -fsSLI --connect-timeout 10 --max-time 30 -o /dev/null \
        -w '%{url_effective}' "https://github.com/$REPO/releases/latest")" ||
        die_temporary "the latest-release lookup at github.com failed"
    TAG="${location##*/}"
    TAG_WAS_RESOLVED=1
    case "$TAG" in
        v[0-9]*) ;;
        *) die "$REPO has no release yet (the latest-release redirect went to $location)" ;;
    esac
    # A release this script installs without being told to is named by three
    # numbers. The downgrade refusal below compares numbers and cannot order
    # anything else, so a tag it cannot order is not installed on its own.
    [[ "$TAG" =~ ^$TAG_NUMBERS$ ]] ||
        die "the latest release is tagged $TAG, which is not vX.Y.Z -- refusing to install it without --tag"
fi
VERSION="${TAG#v}"

if [ "$ALLOW_UNSIGNED" -eq 1 ] && ! is_older_version "$VERSION" "$FIRST_SIGNED_VERSION"; then
    die "--allow-unsigned applies to releases before $FIRST_SIGNED_VERSION; $TAG must carry a signature"
fi

INSTALLED=""
if [ -x "$BIN" ]; then
    INSTALLED="$("$BIN" --version 2>/dev/null | awk '{print $2}')" || INSTALLED=""
fi

refuse_automatic_downgrade

# The two hazards of a downgrade, which nothing else shows the operator before
# the service fails: an older volto refuses a key added after it
# (docs/configuration.md#version-compatibility), and an enabled timer undoes
# --tag. Printed before the decision below, and in a dry run as well, because a
# dry run exists to show that decision.
if is_older_version "$VERSION" "$INSTALLED"; then
    echo "==> $INSTALLED -> $VERSION is a downgrade"
    note "nothing here rewrites the config, and an older volto refuses a key added after it"
    note "-- the whole file, not the key -- so if the service does not come up, look for"
    note "'unknown field' in 'journalctl -u $SERVICE_NAME -e': it names the line to comment"
    note "out in $CONF (see docs/configuration.md, version compatibility)"
    note "and --tag pins nothing: an enabled $TIMER_NAME.timer puts this host back on the"
    note "latest release within a day ('systemctl disable --now $TIMER_NAME.timer' holds it)"
fi

# --interactive asks about a first install only, which is the run that writes
# the config. The terminal is opened now, before anything is downloaded, so a
# run that has none is refused before it has done anything.
if [ "$INTERACTIVE" -eq 1 ]; then
    if [ -f "$CONF" ]; then
        note "--interactive asks nothing here: $CONF exists, and no run rewrites it"
    elif [ "$DRY_RUN" -eq 0 ]; then
        open_terminal
    fi
fi

# --- download and verify -----------------------------------------------------

# The source this script re-installs itself from; a downloaded release carries a
# fresher copy and overrides this below. BASH_SOURCE rather than $0: piped into
# bash this script has no file, BASH_SOURCE is then empty, and $0 is the word
# "bash", which names a file whenever the working directory happens to hold one.
SELF_SOURCE="${BASH_SOURCE[0]:-}"

# Every real run converges the ownership of /etc/volto, the no-op run included,
# so a host takes the new layout on the first run of a script that knows it.
[ "$DRY_RUN" -eq 1 ] || converge_ownership

# Converging means the whole install, not just the binary: a deleted config or
# unit must be regenerated even when the version already matches, and doing so
# needs the tarball (it carries the installer and the example config).
if [ "$INSTALLED" = "$VERSION" ] && [ -f "$CONF" ] && [ -f "$UNIT" ] && [ "$FORCE" -eq 0 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "dry-run: already deployed and intact ($TAG)"
    else
        note "volto $INSTALLED is already deployed and intact ($TAG), nothing to do"
    fi
elif [ "$DRY_RUN" -eq 1 ]; then
    # The check the real path makes before it swaps the binary, made here in the
    # same place in the order: after the advisory, before the decision. A dry run
    # has no downloaded binary to ask, so it asks the one a test named.
    if [ -f "$CONF" ] && [ -n "$CANDIDATE" ]; then
        check_config_with "$CANDIDATE"
    fi

    # Same two questions the real branches below ask, in the same order: a
    # missing config means the first-install path, anything else an update.
    MISSING=""
    [ -f "$CONF" ] || MISSING="$MISSING config"
    [ -f "$UNIT" ] || MISSING="$MISSING unit"
    [ -z "$MISSING" ] || MISSING=" (missing:$MISSING)"

    if [ ! -f "$CONF" ]; then
        echo "dry-run: would install $TAG$MISSING"
        # The installer's first-install options, which a real run passes on.
        # The password is not among them: it goes in the installer's
        # environment.
        [ "${#INSTALL_ARGS[@]}" -eq 0 ] ||
            echo "dry-run: install-selfsigned.sh would get: ${INSTALL_ARGS[*]}"
    elif [ "$FORCE" -eq 1 ] && [ "$INSTALLED" = "$VERSION" ] && [ -z "$MISSING" ]; then
        # The only decision --force adds: everything else it reaches is already
        # an install or an update, and is reported as one.
        echo "dry-run: would reinstall $TAG"
    else
        echo "dry-run: would update ${INSTALLED:-(unknown)} -> $TAG$MISSING"
    fi
else
    NAME="volto-${VERSION}-${TARGET}"
    BASE="https://github.com/$REPO/releases/download/$TAG"

    # Removed by cleanup, the EXIT trap.
    TMP="$(mktemp -d)"
    # The release's binary is run from here, to ask it about the config. On a
    # filesystem mounted noexec that fails, and Linux reports such a file as not
    # executable, so the cause is named before anything is downloaded.
    # findmnt is util-linux, on every Ubuntu host; without it the check after
    # the unpack below still names this as one of two causes.
    if command -v findmnt >/dev/null 2>&1; then
        mount_options="$(findmnt -no OPTIONS --target "$TMP" 2>/dev/null || true)"
        case ",$mount_options," in
            *,noexec,*)
                die "$TMP is on a filesystem mounted noexec, where the release's binary cannot be run -- set TMPDIR to a directory that allows execution (under sudo as 'sudo TMPDIR=<dir> ...', because sudo does not pass the caller's TMPDIR on; for the timer, Environment=TMPDIR= in a drop-in for $TIMER_NAME.service)"
                ;;
        esac
    fi

    # Every network call fits inside the timer service's RuntimeMaxSec=15min
    # (900 s), so systemd cannot stop the run inside the binary swap window
    # below. curl starts no retry after --retry-max-time, and the longest
    # default backoff sleep before the third retry is 4 s, so one call takes at
    # most --retry-max-time + 4 + --max-time. The tarball takes at most
    # 120 + 4 + 300 = 424 s, and SHA256SUMS and its signature 60 + 4 + 60 =
    # 124 s each. With the 30 s latest-release request that is 702 s, which
    # leaves 198 s for the rest of the run. --retry-max-time also stops a
    # server's Retry-After header from setting a longer sleep, from curl 7.79.0
    # on, so the bound holds from that version.
    echo "==> downloading $NAME.tar.gz ($TAG)"
    curl -fsSL --retry 3 --retry-max-time 120 --connect-timeout 10 --max-time 300 \
        -o "$TMP/$NAME.tar.gz" "$BASE/$NAME.tar.gz" ||
        die_temporary "download failed: $BASE/$NAME.tar.gz"
    curl -fsSL --retry 3 --retry-max-time 60 --connect-timeout 10 --max-time 60 \
        -o "$TMP/SHA256SUMS" "$BASE/SHA256SUMS" ||
        die_temporary "download failed: $BASE/SHA256SUMS"

    # Only a 404 says that the release has no signature, and verify_release
    # reads the missing file as a release without one. curl ends with status
    # 22 for every HTTP answer of 400 or above, and with --retry also for a
    # 408, 429 or 5xx that lasted through the retries, so the answer's code is
    # read as well. Any other failure says nothing about the release: calling
    # it unsigned would be false, and the run would not be tried again.
    signature_status=0
    signature_answer="$(curl -fsSL --retry 3 --retry-max-time 60 --connect-timeout 10 --max-time 60 \
        -w '%{http_code}' -o "$TMP/SHA256SUMS.sig" "$BASE/SHA256SUMS.sig")" || signature_status=$?
    case "$signature_status:$signature_answer" in
        0:*) ;;
        22:404) rm -f "$TMP/SHA256SUMS.sig" ;;
        22:*) die_temporary "download failed: $BASE/SHA256SUMS.sig (the server answered HTTP $signature_answer)" ;;
        *) die_temporary "download failed: $BASE/SHA256SUMS.sig (no complete answer from the server, curl status $signature_status)" ;;
    esac

    verify_release

    tar -xzf "$TMP/$NAME.tar.gz" -C "$TMP"
    SRC="$TMP/$NAME"
    [ -f "$SRC/volto" ] || die "the archive did not contain a volto binary"
    [ -x "$SRC/volto" ] ||
        die "$SRC/volto cannot be executed where it was unpacked: the archive's file has no execute bit, or $TMP is on a filesystem mounted noexec (then set TMPDIR to a directory that allows execution, under sudo as 'sudo TMPDIR=<dir> ...')"
    # The installed copy of this script is replaced only from a release whose
    # signature was verified. A release from before signing carries a script
    # that verifies nothing, and installing that one would end the check for
    # every later release.
    if [ "$RELEASE_IS_SIGNED" -eq 1 ] && [ -f "$SRC/script/deploy.sh" ]; then
        SELF_SOURCE="$SRC/script/deploy.sh"
    elif [ "$RELEASE_IS_SIGNED" -eq 0 ]; then
        note "keeping this script as it is: $TAG is not signed, so its copy is not installed"
    fi

    # --- install -------------------------------------------------------------

    if [ ! -f "$CONF" ]; then
        echo "==> no existing install, running the bundled self-signed installer"
        # The installer of an older release refuses an option it does not
        # know only after printing its whole usage text, and the message does
        # not say that the release is the cause. So its --help is read for
        # each option first, the way check_config_with reads the binary's, and
        # an option it does not list ends the run here, before the timer
        # question and before anything is installed. A long option is listed
        # followed by a space, a short one by a comma.
        if [ "${#INSTALL_OPTIONS[@]}" -gt 0 ]; then
            installer_help="$(bash "$SRC/script/install-selfsigned.sh" --help 2>&1 || true)"
            for option in "${INSTALL_OPTIONS[@]}"; do
                [[ "$installer_help" =~ (^|[[:space:]])"$option"([[:space:],]|$) ]] ||
                    die "the installer in $TAG does not know $option, so nothing was installed -- leave $option out, or name a release whose installer has it with --tag"
            done
        fi

        # deploy.sh's own question. The installer asks the rest, then shows its
        # choices and asks before it writes anything, so an answer of no there
        # ends this run before the timer is enabled.
        if [ "$INTERACTIVE" -eq 1 ] && [ "$ENABLE_TIMER" -eq 0 ]; then
            until ask "A daily timer runs this script again and installs each new release." \
                "Enable the daily update timer?" yes && check_yes_no "$ANSWER"; do show_problem; done
            ENABLE_TIMER="$ANSWER"
        fi

        # VOLTO_DEPLOY_ROOT prefixes every path this script decides; the
        # installer has the same seam under its own name, and without this the
        # first-install branch of a run with the deploy root set would write to
        # the real /etc and /usr/local. Set on the call itself rather than
        # exported for the whole script, so the two seams compose and nothing
        # else inherits it. Empty in every real run, which is what the two
        # variables mean. PASSWORD goes the same way, for the reason given
        # where it is defaulted; an empty one makes the installer generate one.
        PASSWORD="$PASSWORD" VOLTO_INSTALL_ROOT="$ROOT" \
            bash "$SRC/script/install-selfsigned.sh" --binary "$SRC/volto" \
            ${INSTALL_ARGS[@]+"${INSTALL_ARGS[@]}"}

        # The update path's health check applied to a first install. The
        # installer already exits nonzero on a failed start; this catches a
        # service that dies in the seconds after the installer's one-second
        # check.
        sleep 3
        systemctl is-active --quiet "$SERVICE_NAME" ||
            die "the first install left $SERVICE_NAME not running -- see: journalctl -u $SERVICE_NAME -e"
    else
        # Before anything on this host moves: the binary about to be installed
        # is asked whether it can read the config that is already here. It
        # either says yes, says nothing useful because it predates the flag, or
        # ends the run with the service still up.
        check_config_with "$SRC/volto"

        if [ "$FORCE" -eq 1 ] && [ "$INSTALLED" = "$VERSION" ]; then
            echo "==> reinstalling volto $VERSION over the same version"
        else
            echo "==> updating volto ${INSTALLED:-(unknown)} -> $VERSION"
        fi

        # A .prev left by an earlier update, when this host had no executable
        # binary or no unit to copy, would otherwise be restored below as if it
        # were the release this run replaced.
        rm -f "$BIN.prev" "$UNIT.prev" "$BIN.new" "$UNIT.new"
        if [ -x "$BIN" ]; then
            install -m 0755 "$BIN" "$BIN.prev"
            note "previous binary kept at $BIN.prev"
        fi
        # The unit is refreshed on every update and carries the version-dependent
        # hardening directives (ProtectProc, RestrictAddressFamilies,
        # SystemCallFilter, LimitNOFILE), which makes it the half most likely to
        # be what stops an older host from coming up. Keep it beside the binary,
        # or the rollback below puts the old binary under the new unit and
        # reports a rollback that did not happen.
        if [ -f "$UNIT" ]; then
            install -m 0644 "$UNIT" "$UNIT.prev"
            note "previous unit kept at $UNIT.prev"
        fi
        # Both `.prev` copies exist from here on. Until the health check passes,
        # a failed command and a signal (INT, TERM, HUP) both run put_back,
        # which puts both copies back. Without the ERR trap, `set -e` would end
        # the run with the new binary under the old unit, or with both new
        # files and the service down; without the signal traps, a Ctrl-C, a
        # dropped SSH session or a stop of the timer's service would end it the
        # same way. A signal that comes while put_back runs is ignored, so the
        # rollback finishes. What nothing here can answer is a SIGKILL or a
        # power loss. A command inside the
        # `if` below is a tested command and does not fire the ERR trap, which
        # is what leaves the health check's rollback reachable for a service
        # that comes up and then dies.
        #
        # The binary and the unit are each written beside their target and
        # renamed over it, so each name holds the old file or the new one and
        # never a partial copy, which systemd would execute or parse.
        trap 'put_back start' ERR
        trap 'put_back start interrupted' INT TERM HUP
        install -m 0755 "$SRC/volto" "$BIN.new"
        mv -f "$BIN.new" "$BIN"
        install -m 0644 "$SRC/script/masque.service" "$UNIT.new"
        mv -f "$UNIT.new" "$UNIT"
        systemctl daemon-reload
        trap 'put_back restart interrupted' INT TERM HUP
        systemctl restart "$SERVICE_NAME"

        # Under Type=notify a release that exits or never reports ready has
        # already failed the restart above, which the ERR trap rolls back. This
        # catches one that came up and then crashed: under Restart=on-failure
        # the service is not "active" again by now.
        sleep 3
        if systemctl is-active --quiet "$SERVICE_NAME"; then
            trap - ERR INT TERM HUP
            note "volto $VERSION is running"
        else
            put_back restart
        fi
    fi
fi

# --- timer -------------------------------------------------------------------

# The installed copy under /usr/local/sbin is what the timer executes; keep it
# in step with the release just deployed. It is written beside its target and
# renamed over it: `install` writes under the name it is given, so until it
# finishes that name holds a partial copy or none, and a rename replaces the
# name in one step.
refresh_self() {
    local resolved
    [ -n "$SELF_SOURCE" ] || return 0
    resolved="$(readlink -f "$SELF_SOURCE" 2>/dev/null || echo "$SELF_SOURCE")"
    # Piped from curl, $0 is not a file; the release download normally overrides
    # SELF_SOURCE with the tarball copy, but on an already-current host there is
    # nothing to copy from -- and nothing that needs refreshing either.
    [ -f "$resolved" ] || return 0
    [ "$resolved" != "$SELF_INSTALLED" ] || return 0
    ! cmp -s "$resolved" "$SELF_INSTALLED" 2>/dev/null || return 0
    install -m 0755 "$resolved" "$SELF_INSTALLED.new"
    mv -f "$SELF_INSTALLED.new" "$SELF_INSTALLED"
    note "installed this script as $SELF_INSTALLED"
}

if [ "$ENABLE_TIMER" -eq 1 ] || [ -f "$TIMER_UNIT" ]; then
    # A dry run touches nothing, and the installed copy is a root-owned system
    # file. The one exception is the test seam: VOLTO_DEPLOY_ROOT relocates every
    # path, so a dry-run test still exercises refresh_self for real.
    if [ "$DRY_RUN" -eq 0 ] || [ -n "$ROOT" ]; then
        refresh_self
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        echo "dry-run: would enable timer"
        exit 0
    fi

    # The timer runs the installed copy. A piped run that installed a release
    # from before signing has no copy to install: it has no file of its own, and
    # the release's copy is not taken. A timer pointing at nothing would fail
    # every day, so it is not enabled.
    [ -f "$SELF_INSTALLED" ] ||
        die "there is no copy of this script to install as $SELF_INSTALLED, so the timer was not enabled -- run this script from a file, or deploy a signed release"

    # Type=exec, not Type=oneshot: systemd 255 and older refuse a Type=oneshot service that sets
    # RestartForceExitStatus=, and leave it in LoadState bad-setting, where the timer cannot start
    # it. Under Type=exec the service is started once the script has been executed and runs until
    # the script exits, so `systemctl start` returns before the run ends.
    #
    # RuntimeMaxSec= bounds the run. The script downloads, and without a bound a stalled network
    # path would hold the daily run indefinitely, and the next tick could not start it. A run
    # stopped at the bound leaves the service failed with Result=timeout.
    #
    # TimeoutStartSec= bounds only the time before the script is executed, with one exception. A
    # run that began under the Type=oneshot unit of 2.5.0 or 2.6.0 writes this text and reloads
    # systemd while it runs, and systemd keeps such a run in the start state. Its start timeout is
    # then this one, counted from the run's start. Without the line it would be the manager's
    # default, 90 seconds unless the host changed it, which would stop a run that has downloaded a
    # release.
    #
    # The timer runs once a day, so a run whose lookup or download failed would leave the host a
    # day behind. Such a run ends with TEMPORARY_FAILURE, and RestartForceExitStatus= runs the
    # service again after RestartSec=. There is no Restart=: a refusal, a rolled-back update and a
    # run stopped at RuntimeMaxSec= wait for a person. The start limit ends the retries: a run and
    # the wait after it take at most RuntimeMaxSec= plus RestartSec=, 25 minutes, so the seventh
    # start falls inside the 3 hours and is refused. `systemctl reset-failed` clears the count for
    # a start by hand.
    #
    # Both units are written beside their target and renamed over it, as the service's unit is.
    # systemd loads no file whose name ends in .new.
    #
    # systemd still holds the text it parsed last, so its LoadState read here says whether it
    # refused the unit this run replaces.
    previous_state=""
    if [ -f "$TIMER_SERVICE" ]; then
        previous_state="$(systemctl show -p LoadState --value "$TIMER_NAME.service" 2>/dev/null || true)"
    fi
    cat >"$TIMER_SERVICE.new" <<'EOF'
[Unit]
Description=Deploy or update volto from the latest GitHub release
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=3h
StartLimitBurst=6

[Service]
Type=exec
RuntimeMaxSec=15min
TimeoutStartSec=15min
ExecStart=/usr/local/sbin/volto-deploy
RestartForceExitStatus=75
RestartSec=10min
EOF

    cat >"$TIMER_UNIT.new" <<'EOF'
[Unit]
Description=Daily volto update check

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
    chmod 0644 "$TIMER_SERVICE.new" "$TIMER_UNIT.new"
    mv -f "$TIMER_SERVICE.new" "$TIMER_SERVICE"
    mv -f "$TIMER_UNIT.new" "$TIMER_UNIT"

    systemctl daemon-reload

    # A unit systemd does not load is a timer that installs nothing, and that the run would
    # otherwise report as done. The release this run installed stays: the fault is in the timer's
    # text, not in the release. A mask is an operator's choice and passes.
    for unit in "$TIMER_NAME.service" "$TIMER_NAME.timer"; do
        state="$(systemctl show -p LoadState --value "$unit" 2>/dev/null || true)"
        case "$state" in
            loaded | masked) ;;
            *) die "systemd does not load $unit (LoadState=${state:-unknown}), so the timer installs no release; volto ${VERSION} stays installed -- see: systemctl status $unit" ;;
        esac
    done
    case "$previous_state" in
        bad-setting | error)
            note "replaced $TIMER_NAME.service, which systemd had refused (LoadState=$previous_state); the timer can start it again"
            ;;
    esac

    if [ "$ENABLE_TIMER" -eq 1 ]; then
        systemctl enable --now "$TIMER_NAME.timer"
        note "enabled $TIMER_NAME.timer (daily, randomized by up to an hour)"
    fi
fi

# --- report ------------------------------------------------------------------

# The report queries the installed binary and systemd; a dry run has decided
# everything it can decide by here.
[ "$DRY_RUN" -eq 0 ] || exit 0

echo
echo "==> done"
echo "volto:   $("$BIN" --version 2>/dev/null || echo "not installed") ($BIN)"
# `systemctl is-active` prints the state and exits nonzero for every state but
# active, so its line is the whole answer, and only no line at all is unknown.
service_state="$(systemctl is-active "$SERVICE_NAME" 2>/dev/null || true)"
echo "service: $SERVICE_NAME is ${service_state:-unknown}"
if systemctl is-active --quiet "$TIMER_NAME.timer" 2>/dev/null; then
    echo "timer:   $TIMER_NAME.timer is active; it deploys new releases daily"
    echo "         (journalctl -u $TIMER_NAME.service shows what each run did)"
fi
