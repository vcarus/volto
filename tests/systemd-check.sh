#!/usr/bin/env bash
#
# The shipped unit under a real systemd: readiness, the start timeout and the
# watchdog (D124). Then the update timer's service: which failed runs systemd
# runs again, and where the retries end.
#
# No cargo test can reach these. They need systemd as PID 1, the unit's sandbox
# and root, so this runs in the `interop` job of .github/workflows/ci.yml, after
# that job's servers have stopped, on a hosted runner, where systemd is PID 1
# and sudo asks for no password. It cannot run on the macOS development host.
#
# The binary is installed by script/install-selfsigned.sh, so the tracked unit
# reaches systemd unchanged, through the real installer. Test timings come from
# drop-ins only.
#
# The checks:
#   0. The install with every first-install option makes the ECH key, the
#      ML-DSA pair and the config with their owner and modes, and the report
#      reads the ML-DSA fingerprint with the host's openssl.
#   1. `systemctl restart` returns 0, the service is active, and the UDP port
#      is bound at the moment it returns.
#   2. With NOTIFY_SOCKET unset by a drop-in, the start fails at the start
#      timeout: the start waits for the server's own READY=1.
#   3. With a short WatchdogSec the service stays active, under the same main
#      PID and with no restart, over four intervals: the keep-alives pass the
#      unit's sandbox.
#   4. After `systemctl daemon-reexec` the service stays active under the same
#      main PID with no restart: the keep-alives reach the re-executed manager.
#   5. After `kill -STOP` on the main PID, systemd logs its watchdog timeout,
#      NRestarts grows, and the service is active again under a new main PID.
#   6. With `WatchdogSec=0` in a drop-in the server's environment has
#      NOTIFY_SOCKET and no WATCHDOG_USEC.
#   7. The timer service that script/deploy.sh writes, with a stand-in for the
#      script and a short RestartSec from a drop-in: after status 75 systemd
#      runs it again, after status 1 it does not, and with status 75 every time
#      the start limit ends the runs at StartLimitBurst.
# On any failure the script prints `systemctl status` and the unit's journal.
#
# Usage: tests/systemd-check.sh BINARY

set -euo pipefail

BINARY="${1:?usage: tests/systemd-check.sh BINARY}"
UNIT=volto
PORT=14443
DROPINS=/etc/systemd/system/$UNIT.service.d

# The timings of checks 2 to 5, in seconds. The watchdog leaves a keep-alive 2 s
# of delay on a busy runner before systemd acts, so check 3 does not fail on
# scheduling alone.
START_TIMEOUT=5
WATCHDOG=4
ABORT_TIMEOUT=5
RESTART_DELAY=1

fail() {
    echo "::error::$*" >&2
    sudo systemctl status "$UNIT" --no-pager --full || true
    sudo journalctl -u "$UNIT" --no-pager -o short-precise || true
    exit 1
}
trap 'fail "the command on line $LINENO failed"' ERR

main_pid() { systemctl show -p MainPID --value "$UNIT"; }
restarts() { systemctl show -p NRestarts --value "$UNIT"; }
active() { [ "$(systemctl is-active "$UNIT" || true)" = active ]; }
port_bound() { [ -n "$(ss -Hlun "sport = :$PORT")" ]; }

# Writes the drop-in $1 with the [Service] lines $2 and reloads systemd.
write_dropin() {
    sudo mkdir -p "$DROPINS"
    printf '[Service]\n%s\n' "$2" | sudo tee "$DROPINS/$1.conf" >/dev/null
    sudo systemctl daemon-reload
}

# Removes the drop-in $1 and reloads systemd.
remove_dropin() {
    sudo rm -f "$DROPINS/$1.conf"
    sudo systemctl daemon-reload
}

systemctl --version | head -n 1

echo "==> installing $BINARY with script/install-selfsigned.sh and every first-install option"
# Every option, so the files they make get the real chown and chmod, and the
# unit's sandbox reads them at start. The checks below need no client, so the
# SNI gate and require_ech change none of them.
report="$(sudo env PASSWORD=systemd-check-not-a-secret script/install-selfsigned.sh \
    --binary "$BINARY" --sni localhost --port "$PORT" --username check \
    --ech-public-name public.example --require-ech --sni-gate --ml-dsa --obfuscation-key)"
printf '%s\n' "$report"
active || fail "the service is not active after the install"

echo "==> 0. the options made their files and their keys"
for entry in "ech.pem 640" "ml-dsa-cert.pem 644" "ml-dsa-key.pem 640" "config.toml 640"; do
    file="/etc/volto/${entry% *}"
    got="$(sudo stat -c '%a %U:%G' "$file")" || fail "$file is missing"
    [ "$got" = "${entry#* } root:volto" ] || fail "$file is $got, not ${entry#* } root:volto"
done
config="$(sudo cat /etc/volto/config.toml)"
for line in 'ech_key = "/etc/volto/ech.pem"' 'ml_dsa_cert = "/etc/volto/ml-dsa-cert.pem"' \
    'ml_dsa_key = "/etc/volto/ml-dsa-key.pem"' 'expected_sni = ["localhost"]' \
    'require_ech = true'; do
    grep -qxF "$line" <<<"$config" || fail "the config has no line $line"
done
grep -qE '^obfuscation_key = "[A-Za-z0-9+/]{43}="$' <<<"$config" ||
    fail "the config has no generated obfuscation key"
# The host's openssl prints the ML-DSA fingerprint. A version that cannot read
# the certificate would leave <unknown> in the report.
grep -qE '^ml-dsa cert: (sha256|SHA256) Fingerprint=([0-9A-F]{2}:){31}[0-9A-F]{2}$' <<<"$report" ||
    fail "the report has no ML-DSA fingerprint"
grep -qF '  # ml_dsa_certificate_sha256 = "' <<<"$report" ||
    fail "the report has no bauta file with the ML-DSA pin"

echo "==> 1. systemctl restart returns once the listener is bound"
sudo systemctl restart "$UNIT" || fail "systemctl restart failed"
port_bound || fail "UDP $PORT is not bound when systemctl restart has returned"
active || fail "the service is not active after systemctl restart returned"

echo "==> 2. without NOTIFY_SOCKET the start fails at the start timeout"
# Restart=no, so that the failed start is not retried while it is judged.
write_dropin no-notify "UnsetEnvironment=NOTIFY_SOCKET
TimeoutStartSec=$START_TIMEOUT
Restart=no"
began=$SECONDS
if sudo systemctl restart "$UNIT"; then
    fail "the start succeeded although the server could not report ready"
fi
took=$((SECONDS - began))
[ "$took" -ge $((START_TIMEOUT - 1)) ] ||
    fail "the start failed after ${took}s, before the ${START_TIMEOUT}s start timeout"
result="$(systemctl show -p Result --value "$UNIT")"
[ "$result" = timeout ] || fail "the start ended with Result=$result and not timeout"
echo "the start failed after ${took}s with Result=$result"
remove_dropin no-notify
sudo systemctl reset-failed "$UNIT"
sudo systemctl restart "$UNIT" || fail "the start failed once NOTIFY_SOCKET was back"

echo "==> 3. with WatchdogSec=$WATCHDOG the keep-alives keep the service up"
write_dropin watchdog "WatchdogSec=$WATCHDOG
TimeoutAbortSec=$ABORT_TIMEOUT
RestartSec=$RESTART_DELAY"
sudo systemctl restart "$UNIT" || fail "the restart under the watchdog drop-in failed"
pid="$(main_pid)"
before="$(restarts)"
sleep $((4 * WATCHDOG))
active || fail "the service is not active after $((4 * WATCHDOG))s under WatchdogSec=$WATCHDOG"
[ "$(main_pid)" = "$pid" ] || fail "the main PID moved from $pid to $(main_pid)"
[ "$(restarts)" = "$before" ] || fail "NRestarts moved from $before to $(restarts)"
[ "$before" = 0 ] || fail "NRestarts is $before and not 0"
echo "main PID $pid, NRestarts $before, after $((4 * WATCHDOG))s"

echo "==> 4. the keep-alives still arrive after systemd re-executes itself"
# volto connects its notification socket once, at startup. A package upgrade of
# systemd runs daemon-reexec, and the keep-alives have to reach the manager
# that comes out of it, or every such upgrade would end in a watchdog restart.
sudo systemctl daemon-reexec
sleep $((3 * WATCHDOG))
active || fail "the service is not active $((3 * WATCHDOG))s after daemon-reexec"
[ "$(main_pid)" = "$pid" ] || fail "the main PID moved from $pid to $(main_pid) after daemon-reexec"
[ "$(restarts)" = "$before" ] || fail "NRestarts moved from $before to $(restarts) after daemon-reexec"
echo "main PID $pid, NRestarts $before, $((3 * WATCHDOG))s after daemon-reexec"

echo "==> 5. a stopped process is restarted by the watchdog"
since="$(date +%s)"
sudo kill -STOP "$pid"
deadline=$((SECONDS + WATCHDOG + ABORT_TIMEOUT + RESTART_DELAY + 20))
until active && [ "$(main_pid)" != "$pid" ] && [ "$(main_pid)" != 0 ]; do
    [ "$SECONDS" -lt "$deadline" ] ||
        fail "the service was not active under a new main PID within the watchdog, abort and restart times plus 20s"
    sleep 1
done
[ "$(restarts)" -ge 1 ] || fail "NRestarts is $(restarts) after the watchdog restart"
# Read once into a variable: `grep -q` on a pipe can end journalctl with
# SIGPIPE, which pipefail would report as a failure.
journal="$(sudo journalctl -u "$UNIT" --no-pager --since "@$since")"
grep -q 'Watchdog timeout' <<<"$journal" ||
    fail "the journal has no watchdog timeout for $UNIT since the process was stopped"
grep -i 'watchdog\|abrt' <<<"$journal" || true
echo "main PID $pid was replaced by $(main_pid), NRestarts $(restarts)"

remove_dropin watchdog

echo "==> 6. WatchdogSec=0 leaves the server without the watchdog variables"
# docs/deployment.md gives this drop-in as the way to switch the watchdog off.
write_dropin no-watchdog "WatchdogSec=0"
sudo systemctl restart "$UNIT" || fail "the restart under WatchdogSec=0 failed"
pid="$(main_pid)"
environment="$(sudo cat "/proc/$pid/environ" | tr '\0' '\n')"
grep -q '^NOTIFY_SOCKET=' <<<"$environment" ||
    fail "the server's environment has no NOTIFY_SOCKET, so this check read the wrong process"
if grep -q '^WATCHDOG_USEC=' <<<"$environment"; then
    fail "WatchdogSec=0 still gives the server $(grep '^WATCHDOG_USEC=' <<<"$environment")"
fi
remove_dropin no-watchdog

echo "==> 7. the update timer's service runs again after status 75 and no other, up to the start limit"
# From here on `fail` prints this unit. The text is the heredoc of
# script/deploy.sh, so the settings under test are the ones a host gets. The
# stand-in counts its runs and exits with its first argument until the run
# named by its second, and with 0 from then on.
UNIT=volto-deploy-check
RETRY_UNIT_FILE=/etc/systemd/system/$UNIT.service
RETRY_STUB=/usr/local/sbin/volto-deploy-check
RETRY_COUNT=/run/volto-deploy-check.count
DROPINS=/etc/systemd/system/$UNIT.service.d
awk '/TIMER_SERVICE\.new" <<.EOF.$/ { f = 1; next } /^EOF$/ { f = 0 } f' script/deploy.sh |
    sudo tee "$RETRY_UNIT_FILE" >/dev/null
grep -q '^RestartForceExitStatus=' "$RETRY_UNIT_FILE" ||
    fail "the timer service read out of script/deploy.sh has no RestartForceExitStatus"
status="$(sed -n 's/^TEMPORARY_FAILURE=//p' script/deploy.sh)"
burst="$(sed -n 's/^StartLimitBurst=//p' "$RETRY_UNIT_FILE")"
[ -n "$status" ] || fail "script/deploy.sh names no TEMPORARY_FAILURE"
[ -n "$burst" ] || fail "the timer service sets no StartLimitBurst"
sudo tee "$RETRY_STUB" >/dev/null <<STUB
#!/bin/sh
runs=\$(cat $RETRY_COUNT 2>/dev/null || echo 0)
runs=\$((runs + 1))
echo "\$runs" > $RETRY_COUNT
[ "\$runs" -ge "\$2" ] || exit "\$1"
STUB
sudo chmod 0755 "$RETRY_STUB"

runs() { cat "$RETRY_COUNT" 2>/dev/null || echo 0; }
state() { systemctl show -p ActiveState --value "$UNIT"; }
result() { systemctl show -p Result --value "$UNIT"; }
# Sets the stand-in's arguments $1 and $2, clears the run count and the start
# limit's count, and starts the service. The start reports the first run, which
# fails in every case here.
start_retry_unit() {
    write_dropin stand-in "ExecStart=
ExecStart=$RETRY_STUB $1 $2
RestartSec=1"
    sudo rm -f "$RETRY_COUNT"
    sudo systemctl reset-failed "$UNIT" 2>/dev/null || true
    sudo systemctl start "$UNIT" || true
}

start_retry_unit "$status" 2
deadline=$((SECONDS + 20))
until [ "$(runs)" = 2 ] && [ "$(state)" = inactive ]; do
    [ "$SECONDS" -lt "$deadline" ] ||
        fail "after status $status the service did not run a second time and end inactive within 20s: $(runs) run(s), $(state)"
    sleep 1
done
# NRestarts is 0 again once the second run has ended, so the run count is the evidence.
[ "$(result)" = success ] || fail "the second run ended with Result=$(result) and not success"
echo "status $status: $(runs) runs, $(state), Result=$(result)"

start_retry_unit 1 2
sleep 5
[ "$(runs)" = 1 ] || fail "after status 1 the service ran $(runs) times and not once"
[ "$(state)" = failed ] || fail "after status 1 the service is $(state) and not failed"
echo "status 1: $(runs) run, $(state)"

start_retry_unit "$status" 1000
deadline=$((SECONDS + 2 * burst + 20))
until [ "$(runs)" -ge "$burst" ] && [ "$(state)" = failed ]; do
    [ "$SECONDS" -lt "$deadline" ] ||
        fail "with status $status every time the service did not reach $burst runs and end failed within $((2 * burst + 20))s: $(runs) run(s), $(state)"
    sleep 1
done
# Three more restart delays: a service that were still being run again would have run by now.
# Result= stays exit-code on systemd 259, so the run count and the state are the evidence.
sleep 3
[ "$(runs)" = "$burst" ] ||
    fail "the start limit ended the runs at $(runs) and not at StartLimitBurst=$burst"
[ "$(state)" = failed ] || fail "after the start limit the service is $(state) and not failed"
echo "status $status every time: $(runs) runs, $(state)"

sudo systemctl reset-failed "$UNIT" 2>/dev/null || true
sudo rm -rf "$DROPINS" "$RETRY_UNIT_FILE" "$RETRY_STUB" "$RETRY_COUNT"
sudo systemctl daemon-reload

echo "==> every check passed"
