#!/usr/bin/env bash
#
# The shipped unit under a real systemd: readiness, the start timeout, the
# watchdog (D124) and the exit status of a failed start. Then the update
# timer's service: which failed runs systemd runs again, and where the retries
# end.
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
#      reads the ML-DSA fingerprint with the host's openssl. `systemd-analyze
#      verify` prints no line that names the installed unit, and does print one
#      for a copy of it with a directive systemd does not know.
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
#   7. The exit status of a failed start. On a config with a key no release
#      knows the server exits 78, the service is failed and is not restarted,
#      and a `systemctl start` with no reset-failed, as the rollback of
#      script/deploy.sh makes, brings it up. On a config that is not there,
#      and on a UDP port another process holds, the server exits 1 and the
#      service is restarted.
#   8. The timer units that script/deploy.sh writes: `systemd-analyze verify`
#      prints no line that names them, apart from the one for their ExecStart=
#      path, which this runner does not have, and the same filter keeps the
#      line for a directive systemd does not know. With Type=oneshot put back it
#      reports the refusal on systemd 255 and older, which shows that the check
#      would have caught the unit of 2.5.0 and 2.6.0. Then the service, with a
#      stand-in for the script and a short RestartSec from a drop-in: systemd
#      loads it, after status 75 it runs it again, after status 1 it does not,
#      a run past a short RuntimeMaxSec is stopped and not run again, and with
#      status 75 every time the start limit ends the runs at StartLimitBurst.
#      Each result line names the systemd version.
#   9. The change of type on a host whose systemd loads the Type=oneshot unit
#      of 2.5.0 and 2.6.0: a run that began under that unit writes the unit of
#      script/deploy.sh and reloads systemd while it runs. It is not stopped at
#      the reload and ends with Result=success, and a status 75 after the
#      reload is still run again. On systemd 255 and older, which refuse that
#      unit, no run starts under it, and the section says it is skipped.
# On any failure the script prints `systemctl status` and the unit's journal.
#
# The `interop` job runs it on ubuntu-latest (systemd 259), and the `systemd`
# job on ubuntu-24.04 (systemd 255).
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
SYSTEMD_VERSION="$(systemctl --version | awk 'NR == 1 { print $2 }')"

echo "==> installing $BINARY with script/install-selfsigned.sh and every first-install option"
# Every option, so the files they make get the real chown and chmod, and the
# unit's sandbox reads them at start. The checks below need no client, so the
# SNI gate and require_ech change none of them.
report="$(sudo env PASSWORD=systemd-check-not-a-secret script/install-selfsigned.sh \
    --binary "$BINARY" --sni localhost --port "$PORT" --username check \
    --ech-public-name public.example --require-ech --sni-gate --ml-dsa --obfuscation-key --fec)"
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
    'require_ech = true' 'fec = true'; do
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
grep -qxF '  fec = true' <<<"$report" || fail "the report has no bauta file with fec = true"
# Here, before any drop-in, so the unit judged is the tracked one as the
# installer wrote it. `verify` exits 0 on a directive it does not know and
# only prints a line, so any line that names the unit fails. Lines about the
# runner's own units are left out: systemd 259 prints some for them. The exit
# status is printed and not judged, since it does not say which unit a fault is
# in.
verified_status=0
verified="$(systemd-analyze verify "/etc/systemd/system/$UNIT.service" 2>&1)" || verified_status=$?
printf '%s\n' "$verified"
echo "systemd-analyze verify exited with status $verified_status"
named_pattern="(^|/)$UNIT\.service[: ]"
named="$(grep -E "$named_pattern" <<<"$verified" || true)"
[ -z "$named" ] ||
    fail "systemd $SYSTEMD_VERSION: systemd-analyze verify prints these lines for $UNIT.service: $named"
echo "systemd $SYSTEMD_VERSION: systemd-analyze verify prints no line for $UNIT.service"
# The check above passes on silence, which a verify that never loaded the unit would also give.
# The control is the installed unit with one directive no systemd knows, verified the same way,
# and the same pattern must catch the line that names that directive. systemd prints that line
# on every version, so the control speaks on every runner. The control keeps the unit's name, so
# the pattern is the same string and not one rewritten for another name. It sits in a directory
# of its own, which verify searches first and the manager never reads.
verify_control_dir="$(mktemp -d)"
awk '{ print } $0 == "[Service]" { print "VoltoVerifyControl=yes" }' \
    "/etc/systemd/system/$UNIT.service" >"$verify_control_dir/$UNIT.service"
grep -qx 'VoltoVerifyControl=yes' "$verify_control_dir/$UNIT.service" ||
    fail "the control has no unknown directive: the installed unit has no [Service] line"
control="$(systemd-analyze verify "$verify_control_dir/$UNIT.service" 2>&1 || true)"
caught="$(grep -E "$named_pattern" <<<"$control" | grep -F VoltoVerifyControl || true)"
if [ -z "$caught" ]; then
    printf '%s\n' "$control"
    fail "systemd $SYSTEMD_VERSION: the pattern catches no line about the unknown directive of the control, so the check above proves nothing here"
fi
echo "systemd $SYSTEMD_VERSION: the control with an unknown directive is caught: $(head -n 1 <<<"$caught")"
rm -rf "$verify_control_dir"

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

echo "==> 7. a refused file leaves the service failed, a missing file and a taken port are restarted"
# The status of a start that fails, and what the unit does after it. The
# drop-in points ExecStart at a config of the case's own and shortens
# RestartSec, so a restart comes within the wait.
exit_status() { systemctl show -p ExecMainStatus --value "$UNIT"; }
state() { systemctl show -p ActiveState --value "$UNIT"; }
# Writes the drop-in that starts the service on the file $1, and restarts it,
# which must fail: the server exits before READY=1. Sets RESTARTS_AT_START to
# NRestarts as the failed restart left it.
start_on() {
    write_dropin exit-status "ExecStart=
ExecStart=/usr/local/bin/volto --config $1
RestartSec=$RESTART_DELAY"
    sudo systemctl reset-failed "$UNIT" 2>/dev/null || true
    if sudo systemctl restart "$UNIT"; then
        fail "the start on $1 succeeded"
    fi
    RESTARTS_AT_START="$(restarts)"
}
# Waits until systemd has restarted the service after the failed start and the
# server has exited with status $1.
#
# The two are read together and polled. systemd sets ExecMainStatus back to 0
# when it starts the next main process, and each start on these files exits
# again at once, so a single reading after the restart can fall inside a start
# and read 0. A server that exits with another status never shows $1, and one
# that is not restarted never moves NRestarts, so either fails at the deadline.
wait_for_a_restart_after() {
    local deadline=$((SECONDS + 20))
    until [ "$(restarts)" -gt "$RESTARTS_AT_START" ] && [ "$(exit_status)" = "$1" ]; do
        [ "$SECONDS" -lt "$deadline" ] ||
            fail "no restart after an exit with status $1 within 20s: status $(exit_status), NRestarts $(restarts), was $RESTARTS_AT_START, $(state)"
        sleep 0.2
    done
}

# A file the binary reads and refuses: the installed config with a key no
# release knows, in the same directory with the same owner and mode.
refused=/etc/volto/check-refused.toml
printf '%s\na_key_no_release_knows = 1\n' "$config" | sudo tee "$refused" >/dev/null
sudo chown root:volto "$refused"
sudo chmod 0640 "$refused"
start_on "$refused"
# Three restart delays: a service restarted after 78 would have been by now.
sleep $((3 * RESTART_DELAY + 2))
[ "$(exit_status)" = 78 ] || fail "a refused file exited with status $(exit_status) and not 78"
[ "$(state)" = failed ] || fail "after status 78 the service is $(state) and not failed"
[ "$(restarts)" = "$RESTARTS_AT_START" ] ||
    fail "after status 78 NRestarts moved from $RESTARTS_AT_START to $(restarts)"
echo "a refused file: status $(exit_status), $(state), NRestarts $(restarts)"
# What the rollback of script/deploy.sh does after a failed restart: put the
# files back, daemon-reload, and `systemctl start`, with no reset-failed. The
# start has to bring the service up from `failed`.
remove_dropin exit-status
sudo systemctl start "$UNIT" || fail "a start from failed after status 78 failed"
active || fail "the service is not active after a start from failed"
sudo rm -f "$refused"
echo "a start from failed after status 78 brings the service up"

start_on /etc/volto/check-missing.toml
wait_for_a_restart_after 1
echo "a missing file: status $(exit_status), restarted $(restarts) times"
sudo systemctl stop "$UNIT"
remove_dropin exit-status
sudo systemctl reset-failed "$UNIT" 2>/dev/null || true

# The installer writes listen = "0.0.0.0:PORT", and the holder binds the same
# address, which the server's own bind then finds taken.
grep -qxF "listen = \"0.0.0.0:$PORT\"" <<<"$config" ||
    fail "the installed config does not listen on 0.0.0.0:$PORT"
python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", int(sys.argv[1])))
time.sleep(120)' "$PORT" &
holder=$!
deadline=$((SECONDS + 10))
until port_bound; do
    [ "$SECONDS" -lt "$deadline" ] || fail "the holder did not bind UDP $PORT within 10s"
    sleep 1
done
start_on /etc/volto/config.toml
wait_for_a_restart_after 1
echo "a taken port: status $(exit_status), restarted $(restarts) times"
sudo systemctl stop "$UNIT"
kill "$holder"
wait "$holder" 2>/dev/null || true
remove_dropin exit-status
sudo systemctl reset-failed "$UNIT" 2>/dev/null || true
sudo systemctl start "$UNIT" || fail "the start after the taken port was freed failed"
active || fail "the service is not active after the taken port was freed"

echo "==> 8. systemd $SYSTEMD_VERSION loads the update timer's units, and its service runs again after status 75 and no other, up to the start limit"
# From here on `fail` prints this unit. The texts are the heredocs of
# script/deploy.sh, so the settings under test are the ones a host gets.
UNIT=volto-deploy-check
RETRY_UNIT_FILE=/etc/systemd/system/$UNIT.service
RETRY_STUB=/usr/local/sbin/volto-deploy-check
RETRY_COUNT=/run/volto-deploy-check.count
DROPINS=/etc/systemd/system/$UNIT.service.d
# Prints the heredoc of script/deploy.sh that writes the file whose variable is $1.
heredoc() { awk -v name="$1" 'index($0, "cat >\"$" name ".new\"") { f = 1; next } /^EOF$/ { f = 0 } f' script/deploy.sh; }
timer_service="$(heredoc TIMER_SERVICE)"
timer_unit="$(heredoc TIMER_UNIT)"
grep -q '^RestartForceExitStatus=' <<<"$timer_service" ||
    fail "the timer service read out of script/deploy.sh has no RestartForceExitStatus"
grep -q '^OnCalendar=' <<<"$timer_unit" ||
    fail "the timer read out of script/deploy.sh has no OnCalendar"

# `systemd-analyze verify` loads the units the way the manager does and logs
# what it refuses: the setting with "Refusing", and the start it then cannot
# make with "bad unit file setting". It also logs a directive it ignores, and
# then still loads the unit, so every line that names these units fails, not
# only a refusal. Only lines that name them count, since the units they pull
# in are the runner's own. The units are written under their real names, so
# the timer finds its service.
#
# One line is left out, by its whole text: the one that says the ExecStart=
# path is not executable. The script is not installed on this runner, so that
# path does not exist, and the line says nothing about the unit's settings.
# That missing path is also why the exit status of `verify` is not read.
refusals='volto-deploy.*(Refusing|bad unit file setting)'
exec_start="$(sed -n 's/^ExecStart=//p' <<<"$timer_service")"
[ -n "$exec_start" ] || fail "the timer service read out of script/deploy.sh has no ExecStart"
missing_path="volto-deploy.service: Command $exec_start is not executable: No such file or directory"
verify_dir="$(mktemp -d)"
control_dir="$(mktemp -d)"
printf '%s\n' "$timer_service" >"$verify_dir/volto-deploy.service"
printf '%s\n' "$timer_unit" >"$verify_dir/volto-deploy.timer"
verified="$(systemd-analyze verify "$verify_dir/volto-deploy.service" "$verify_dir/volto-deploy.timer" 2>&1 || true)"
printf '%s\n' "$verified"
named="$(grep -F 'volto-deploy' <<<"$verified" | grep -vxF "$missing_path" || true)"
[ -z "$named" ] ||
    fail "systemd $SYSTEMD_VERSION: systemd-analyze verify prints these lines for the timer's units: $named"
echo "systemd $SYSTEMD_VERSION: systemd-analyze verify prints no line for the timer's units but the one for the missing $exec_start"
# The first control, for every version: the same two units, the service with one directive no
# systemd knows, through the same filter, which must keep the line that names that directive. It
# shows that verify loaded the service and that the line left out by its whole text does not hide
# a real one.
unknown_dir="$(mktemp -d)"
awk '{ print } $0 == "[Service]" { print "VoltoVerifyControl=yes" }' \
    <<<"$timer_service" >"$unknown_dir/volto-deploy.service"
printf '%s\n' "$timer_unit" >"$unknown_dir/volto-deploy.timer"
grep -qx 'VoltoVerifyControl=yes' "$unknown_dir/volto-deploy.service" ||
    fail "the control has no unknown directive: the timer service has no [Service] line"
control="$(systemd-analyze verify "$unknown_dir/volto-deploy.service" "$unknown_dir/volto-deploy.timer" 2>&1 || true)"
caught="$(grep -F 'volto-deploy' <<<"$control" | grep -vxF "$missing_path" | grep -F VoltoVerifyControl || true)"
if [ -z "$caught" ]; then
    printf '%s\n' "$control"
    fail "systemd $SYSTEMD_VERSION: the filter keeps no line about the unknown directive of the control, so the check above proves nothing here"
fi
echo "systemd $SYSTEMD_VERSION: the timer control with an unknown directive is caught: $(head -n 1 <<<"$caught")"
rm -rf "$unknown_dir"
# The second control: the same service with Type=oneshot, the type of 2.5.0 and 2.6.0.
# systemd 255 and older refuse it, and the check above must see that refusal.
printf '%s\n' "${timer_service/Type=exec/Type=oneshot}" >"$control_dir/volto-deploy.service"
grep -qx 'Type=oneshot' "$control_dir/volto-deploy.service" ||
    fail "the control has no Type=oneshot: the timer service is no longer Type=exec"
control="$(systemd-analyze verify "$control_dir/volto-deploy.service" 2>&1 || true)"
if grep -Eq "$refusals" <<<"$control"; then
    echo "systemd $SYSTEMD_VERSION: the Type=oneshot control is refused: $(grep -E "$refusals" <<<"$control" | head -n 1)"
elif [ "$SYSTEMD_VERSION" -le 255 ]; then
    printf '%s\n' "$control"
    fail "systemd $SYSTEMD_VERSION does not report the refusal of the Type=oneshot control, so the check above proves nothing here"
else
    echo "systemd $SYSTEMD_VERSION: the Type=oneshot control loads, as it does from systemd 256 on"
fi
rm -rf "$verify_dir" "$control_dir"

status="$(sed -n 's/^TEMPORARY_FAILURE=//p' script/deploy.sh)"
burst="$(sed -n 's/^StartLimitBurst=//p' <<<"$timer_service")"
[ -n "$status" ] || fail "script/deploy.sh names no TEMPORARY_FAILURE"
[ -n "$burst" ] || fail "the timer service sets no StartLimitBurst"
printf '%s\n' "$timer_service" | sudo tee "$RETRY_UNIT_FILE" >/dev/null
sudo systemctl daemon-reload
load_state="$(systemctl show -p LoadState --value "$UNIT")"
[ "$load_state" = loaded ] ||
    fail "systemd $SYSTEMD_VERSION does not load the timer's service: LoadState=$load_state"
echo "systemd $SYSTEMD_VERSION: the timer's service is $load_state"

# The stand-in counts its runs. With `stall` as its first argument it then
# sleeps past any bound here. Otherwise it exits with its first argument until
# the run named by its second, and with 0 from then on.
sudo tee "$RETRY_STUB" >/dev/null <<STUB
#!/bin/sh
runs=\$(cat $RETRY_COUNT 2>/dev/null || echo 0)
runs=\$((runs + 1))
echo "\$runs" > $RETRY_COUNT
[ "\$1" != stall ] || exec sleep 600
[ "\$runs" -ge "\$2" ] || exit "\$1"
STUB
sudo chmod 0755 "$RETRY_STUB"

runs() { cat "$RETRY_COUNT" 2>/dev/null || echo 0; }
result() { systemctl show -p Result --value "$UNIT"; }
# Sets the stand-in's arguments $1 and $2 and the drop-in's further lines $3,
# clears the run count and the start limit's count, and starts the service. The
# service is not Type=oneshot, so the start returns once the stand-in has been
# executed and says nothing of how the run ends. A stand-in that exits at once
# can still end before systemd has finished the start, which then fails, so the
# checks read the state and not the start's status.
start_retry_unit() {
    write_dropin stand-in "ExecStart=
ExecStart=$RETRY_STUB $1 $2
RestartSec=1
${3:-}"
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
echo "systemd $SYSTEMD_VERSION: status $status: $(runs) runs, $(state), Result=$(result)"

start_retry_unit 1 2
sleep 5
[ "$(runs)" = 1 ] || fail "after status 1 the service ran $(runs) times and not once"
[ "$(state)" = failed ] || fail "after status 1 the service is $(state) and not failed"
echo "systemd $SYSTEMD_VERSION: status 1: $(runs) run, $(state)"

# A short RuntimeMaxSec in place of the 15 minutes: the stalled run is stopped
# at the bound, and the signal that stops it is not status 75.
start_retry_unit stall 0 "RuntimeMaxSec=2"
deadline=$((SECONDS + 20))
until [ "$(state)" = failed ]; do
    [ "$SECONDS" -lt "$deadline" ] ||
        fail "a run past RuntimeMaxSec=2 was not stopped and failed within 20s: $(runs) run(s), $(state)"
    sleep 1
done
sleep 3
[ "$(runs)" = 1 ] || fail "a run stopped at RuntimeMaxSec ran $(runs) times and not once"
[ "$(result)" = timeout ] || fail "a run stopped at RuntimeMaxSec ended with Result=$(result) and not timeout"
echo "systemd $SYSTEMD_VERSION: stalled: $(runs) run, $(state), Result=$(result)"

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
echo "systemd $SYSTEMD_VERSION: status $status every time: $(runs) runs, $(state), Result=$(result)"

sudo systemctl reset-failed "$UNIT" 2>/dev/null || true
sudo rm -rf "$DROPINS" "$RETRY_UNIT_FILE" "$RETRY_STUB" "$RETRY_COUNT"
sudo systemctl daemon-reload

echo "==> 9. systemd $SYSTEMD_VERSION: a run under the Type=oneshot unit of 2.5.0 and 2.6.0 replaces it with the current unit and goes on"
# The text 2.5.0 and 2.6.0 wrote for the timer's service, as a literal: those
# releases are what a host runs before its first run of the current script.
OLD_TIMER_SERVICE='[Unit]
Description=Deploy or update volto from the latest GitHub release
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=3h
StartLimitBurst=6

[Service]
Type=oneshot
TimeoutStartSec=15min
ExecStart=/usr/local/sbin/volto-deploy
RestartForceExitStatus=75
RestartSec=10min'
NEXT_TEXT=/run/volto-deploy-check.next
SEEN=/run/volto-deploy-check.seen
printf '%s\n' "$timer_service" | sudo tee "$NEXT_TEXT" >/dev/null

# The stand-in counts its runs, and only its first run does more. Two seconds
# in, it replaces the unit file with the current text by rename, as
# script/deploy.sh does, and reloads systemd. It records the type and sub-state
# systemd then reports for it, runs $2 seconds more, records that it reached its
# end and exits with $1. Every later run exits 0 at once. The drop-in that
# names it is a file of its own, so the rewrite of the unit file keeps it.
sudo tee "$RETRY_STUB" >/dev/null <<STUB
#!/bin/sh
runs=\$(cat $RETRY_COUNT 2>/dev/null || echo 0)
runs=\$((runs + 1))
echo "\$runs" > $RETRY_COUNT
[ "\$runs" -eq 1 ] || exit 0
sleep 2
cp $NEXT_TEXT $RETRY_UNIT_FILE.new
mv -f $RETRY_UNIT_FILE.new $RETRY_UNIT_FILE
systemctl daemon-reload
echo "Type=\$(systemctl show -p Type --value $UNIT) SubState=\$(systemctl show -p SubState --value $UNIT)" > $SEEN
sleep "\$2"
echo "reached its end" >> $SEEN
exit "\$1"
STUB
sudo chmod 0755 "$RETRY_STUB"

# Writes the old text, the stand-in's drop-in with the arguments $1 and $2,
# clears the counts and starts the service without waiting: a start of a
# Type=oneshot service returns only when its run has ended.
start_under_old_unit() {
    printf '%s\n' "$OLD_TIMER_SERVICE" | sudo tee "$RETRY_UNIT_FILE" >/dev/null
    write_dropin stand-in "ExecStart=
ExecStart=$RETRY_STUB $1 $2
RestartSec=1"
    sudo rm -f "$RETRY_COUNT" "$SEEN"
    sudo systemctl reset-failed "$UNIT" 2>/dev/null || true
    sudo systemctl start --no-block "$UNIT"
}

printf '%s\n' "$OLD_TIMER_SERVICE" | sudo tee "$RETRY_UNIT_FILE" >/dev/null
sudo systemctl daemon-reload
old_state="$(systemctl show -p LoadState --value "$UNIT")"
if [ "$SYSTEMD_VERSION" -le 255 ] && [ "$old_state" = bad-setting ]; then
    echo "systemd $SYSTEMD_VERSION: section 9 skipped: systemd $SYSTEMD_VERSION does not load the Type=oneshot unit of 2.5.0 and 2.6.0 (LoadState=$old_state), so no run starts under it"
elif [ "$old_state" != loaded ]; then
    fail "systemd $SYSTEMD_VERSION: expected $UNIT to load (LoadState=$old_state)"
else
    start_under_old_unit 0 4
    deadline=$((SECONDS + 20))
    until [ "$(runs)" = 1 ] && sudo grep -q 'reached its end' "$SEEN" 2>/dev/null && [ "$(state)" = inactive ]; do
        [ "$SECONDS" -lt "$deadline" ] ||
            fail "the run that replaced its own unit did not reach its end and leave the service inactive within 20s: $(runs) run(s), $(state), Result=$(result)"
        sleep 1
    done
    [ "$(result)" = success ] || fail "the run that replaced its own unit ended with Result=$(result) and not success"
    seen="$(sudo head -n 1 "$SEEN")"
    [ "$(systemctl show -p Type --value "$UNIT")" = exec ] ||
        fail "after the run the service is Type=$(systemctl show -p Type --value "$UNIT") and not exec"
    echo "systemd $SYSTEMD_VERSION: transition: 1 run, after the reload $seen, reached its end, $(state), Result=$(result)"

    start_under_old_unit "$status" 1
    deadline=$((SECONDS + 20))
    until [ "$(runs)" = 2 ] && [ "$(state)" = inactive ]; do
        [ "$SECONDS" -lt "$deadline" ] ||
            fail "after status $status from the run that replaced its own unit the service did not run a second time and end inactive within 20s: $(runs) run(s), $(state)"
        sleep 1
    done
    [ "$(result)" = success ] || fail "the second run after the change of type ended with Result=$(result) and not success"
    echo "systemd $SYSTEMD_VERSION: transition with status $status: $(runs) runs, $(state), Result=$(result)"
fi

sudo systemctl reset-failed "$UNIT" 2>/dev/null || true
sudo rm -rf "$DROPINS" "$RETRY_UNIT_FILE" "$RETRY_STUB" "$RETRY_COUNT" "$NEXT_TEXT" "$SEEN"
sudo systemctl daemon-reload

echo "==> every check passed"
