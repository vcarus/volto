#!/usr/bin/env bash
# The interop fixture, shared by the `interop` job in .github/workflows/ci.yml
# and by ./run-local.sh.
#
# Both need the same three things before any suite can run: a self-signed
# certificate the clients will validate, a server configuration that matches
# the VOLTO_* environment the suites read, and a way to wait for the server to
# be listening.
#
# What is deliberately *not* here is starting and stopping the server. The two
# callers differ there for a structural reason rather than by accident: a CI
# step is its own process, so the server has to outlive the step that started
# it and is reaped by a later `if: always()` step through a pid file, while
# run-local.sh is one shell from beginning to end and kills its own child from
# an EXIT trap. Six lines apiece, and no shared shape worth naming.
#
# Usage, with VOLTO_ADDR / VOLTO_SNI / VOLTO_USER / VOLTO_PASSWORD in the
# environment, VOLTO_ECH_ADDR for prepare-ech, and VOLTO_SHUTDOWN_ADDR for
# prepare-shutdown:
#
#   serve.sh prepare          <workdir>          # cert.pem, key.pem, config.toml
#   serve.sh prepare-ech      <workdir> <volto>  # ech.pem, ech.list, ech-other.list, config-ech.toml
#   serve.sh prepare-shutdown <workdir>          # config-shutdown.toml
#   serve.sh wait             <logfile> <pid>    # block until the server is accepting
#   serve.sh check            <logfile> [pid]    # judge the log the run left behind
#
# `prepare` leaves the certificate at <workdir>/cert.pem, the key beside it,
# and the configuration at <workdir>/config.toml. `prepare-ech` runs after it:
# it writes a second configuration, for a second server on VOLTO_ECH_ADDR with
# the same certificate, an ECH key and `require_ech = true`, and the two
# ECHConfigLists the masque-go ECH case reads, one for that key and one for a
# key the server does not hold, generated with the volto binary given.
# `prepare-shutdown` runs after `prepare` and writes a third configuration,
# for a server on VOLTO_SHUTDOWN_ADDR that the aioquic suite starts and stops
# itself to see the GOAWAY a SIGTERM sends.
set -euo pipefail

# The certificate: regenerated only when absent or within an hour of expiring,
# so a repeated local run skips openssl. One day of validity, which is a
# runner's whole life and long enough for a local afternoon.
prepare_certificate() {
    local work="$1"
    if openssl x509 -checkend 3600 -noout -in "$work/cert.pem" 2>/dev/null; then
        return 0
    fi
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha384 \
        -keyout "$work/key.pem" -out "$work/cert.pem" \
        -days 1 -nodes -subj "/CN=$VOLTO_SNI" \
        -addext "subjectAltName=DNS:$VOLTO_SNI"
}

# The configuration is cheap enough to write every run, and writing it keeps it
# honest against this run's environment rather than a previous run's.
write_config() {
    local work="$1"
    cat > "$work/config.toml" <<EOF
[server]
listen = "$VOLTO_ADDR"
cert = "$work/cert.pem"
key = "$work/key.pem"

[auth]
users = [{ username = "$VOLTO_USER", password = "$VOLTO_PASSWORD" }]

[security]
# The interop targets are echo servers on loopback, which the default policy
# refuses -- as it must in production. Port 25 stays denied by default, which
# is what the refusal test drives.
allow_private_networks = true

[limits]
# Sized to the host this run has, not to a production host. The GitHub runner
# grants 212992 bytes per UDP socket (net.core.wmem_max) and a 65536-descriptor
# soft limit, and the defaults, 2 MiB per socket and 256 x 256 tunnels, draw the
# two warnings the server writes for a host that cannot grant them (log_id
# einsvqj5 and bt1hbfco). Those are true statements about the runner and say
# nothing about the foreign clients, so the fixture asks for what the runner
# has and the check below keeps its list at the two lines this run earns. The
# tunnels the suites open on one loopback need none of the headroom either
# figure gives up.
socket_recv_buffer = 212992
socket_send_buffer = 212992
max_connections = 16
max_targets_per_conn = 64

[log]
# Every inbound request is logged with its headers, so a client-side failure
# can be read off the server side too.
level = "debug"
EOF
    # Private, as an installed file is: a configuration file every local user
    # can read draws a WARN at startup, which check_log would count.
    chmod 600 "$work/config.toml"
}

# The ECH server: the same listener settings and credentials, an ECH key, and
# require_ech, so that a client without the key gets no reply at all. Both keys
# are fresh on every run (`ech-keygen` never overwrites a file) and share one
# config_id, so the list for the other key differs from ours only in the key:
# the server has to run HPKE to tell them apart.
write_ech_config() {
    local work="$1" volto="$2"
    rm -f "$work/ech.pem" "$work/ech-other.pem"
    "$volto" ech-keygen --public-name public.example --config-id 7 --out "$work/ech.pem" \
        | tr -d '\n' > "$work/ech.list"
    "$volto" ech-keygen --public-name public.example --config-id 7 --out "$work/ech-other.pem" \
        | tr -d '\n' > "$work/ech-other.list"
    cat > "$work/config-ech.toml" <<EOF
[server]
listen = "$VOLTO_ECH_ADDR"
cert = "$work/cert.pem"
key = "$work/key.pem"
ech_key = "$work/ech.pem"

[auth]
users = [{ username = "$VOLTO_USER", password = "$VOLTO_PASSWORD" }]

[security]
allow_private_networks = true
require_ech = true

[limits]
socket_recv_buffer = 212992
socket_send_buffer = 212992
max_connections = 16
max_targets_per_conn = 64

[log]
level = "debug"
EOF
    chmod 600 "$work/config-ech.toml"
}

# The shutdown server: the first server's configuration on VOLTO_SHUTDOWN_ADDR,
# with a grace long enough that its drain ends when the test's tunnel ends. The
# aioquic suite starts it from VOLTO_BINARY, sends it SIGTERM, and writes its
# log to server-shutdown.log beside this file.
write_shutdown_config() {
    local work="$1"
    awk -v addr="$VOLTO_SHUTDOWN_ADDR" '
        /^listen = / { print "listen = \"" addr "\""; print "shutdown_grace = 300"; next }
        { print }' "$work/config.toml" > "$work/config-shutdown.toml"
    chmod 600 "$work/config-shutdown.toml"
}

# Poll for the line the accept loop logs once it is bound, rather than sleeping:
# a fixed sleep is either flaky or slow, and QUIC listens on UDP so there is no
# TCP connect to probe with. A server that died on the way up is reported as
# that rather than as a timeout.
wait_until_ready() {
    local log="$1" pid="$2"
    for _ in $(seq 1 60); do
        if grep -q "accepting QUIC connections" "$log" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "the server exited during startup:" >&2
            cat "$log" >&2
            return 1
        fi
        sleep 0.5
    done
    echo "the server did not become ready within 30s" >&2
    cat "$log" >&2
    return 1
}

# The server log is judged rather than only printed. CLAUDE.md names the interop
# job as the only independent judge of src/h3, because the in-tree test client is
# built on volto::h3; a run in which every foreign client is satisfied while the
# server logs an error is exactly what that job exists to catch, and no
# suite can see the server side. The filter list lives here so that ./run-local.sh
# and the CI job apply the same one.
#
# These lines are permitted, and only these: the private-networks notice this
# configuration asks for, the 407 the missing-credentials tests draw on
# purpose, and the lines the aioquic suite's malformed-input tests draw, each
# listed below with the test that draws it. Anything else at WARN, and any
# ERROR at all, is a finding.
#
# Two findings are not WARN lines. A task the server spawns for a connection or
# a tunnel ends alone when it panics (`panic = "unwind"` in Cargo.toml), and
# Rust's default panic hook writes `thread '...' panicked at <file>:<line>:<col>:`
# to stderr, which has no level token: the check fails on that text. A server
# that is gone when the check runs is the other one, so given the server's pid
# the check fails when no process has it.
#
# The authentication filter is keyed by log_id, which D100 makes the stable
# half of a line. 3gmzhaq7 is the "authentication failed"
# statement in src/conn.rs.
# The `reason=` field stays in the pattern: the id covers every authentication
# failure, including a malformed credentials field, and only the
# credential-less one and the wrong password listed below are expected here. The private-networks filter stays on the message text, because
# that warning reaches the log through the generic configuration-warning
# statement in src/bin/volto/main.rs, whose id f9be058r covers every
# configuration warning there is; keying on it would suppress the rest of
# them too.
#
# The aioquic suite's lines are keyed by log_id as well, each with a field
# that holds the value its test sends, so the same statement drawn by anything
# else is still a finding:
# - wh1im9zt, a UDP payload over 65527 bytes aborting its session in
#   src/tunnel/udp/session.rs, with the 65528 bytes of
#   test_a_payload_over_65527_bytes_aborts_its_session.
# - 3gmzhaq7 with reason "credentials rejected", the wrong password of
#   test_a_wrong_password_is_challenged_under_either_header. The reason is the
#   whole key, as for the credential-less 407 above.
# - 9pds6tk6, the closing line of a connection in src/quic/close.rs, with the
#   Quarter Stream ID 2^60 that
#   test_a_quarter_stream_id_past_2_60_closes_the_connection sends. The id
#   covers every connection closed with an error, so the error text is in the
#   pattern up to that number.
check_log() {
    local log="$1" pid="${2:-}"
    [ -s "$log" ] || {
        echo "the server log at $log is missing or empty" >&2
        return 1
    }

    # The server colours its output unless journald is reading it: init_tracing
    # only turns ANSI off under $JOURNAL_STREAM, and tracing-subscriber's own
    # default consults NO_COLOR and nothing else. A log redirected into a file
    # therefore holds " WARN\033[0m " rather than " WARN ", and every pattern
    # below would read a line that is not there.
    local esc plain
    esc="$(printf '\033')"
    plain="$(sed "s/${esc}\[[0-9;]*m//g" "$log")"

    # Floor, in D100's shape. This configuration always draws the
    # private-networks warning at startup, so a reader that cannot see that one
    # line is broken and must say so rather than report a clean log. The floor
    # requires the level token in the shape the filter below reads, " WARN ",
    # because the colour codes surround the level and not the message: a floor
    # on the message text alone matches whether or not the strip above worked.
    # A here-string, not a pipe: grep -q exits at the first match, and under
    # pipefail the writer it leaves behind fails the floor with SIGPIPE once
    # the log outgrows the pipe buffer.
    grep -qE ' WARN .*allow_private_networks is on' <<< "$plain" || {
        echo "the private-networks warning this configuration always draws is not in $log:" >&2
        echo "this check cannot read the log, so it cannot judge it" >&2
        return 1
    }

    if grep -n 'panicked at' <<< "$plain" >&2; then
        echo "a task panicked in $log" >&2
        return 1
    fi
    if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
        echo "the server that wrote $log is no longer running" >&2
        return 1
    fi

    local unexpected
    unexpected="$(printf '%s\n' "$plain" | grep -E ' (WARN|ERROR) ' \
        | grep -v "allow_private_networks is on" \
        | grep -vE 'log_id="3gmzhaq7".*reason="(no credentials|credentials rejected)"' \
        | grep -vE 'log_id="wh1im9zt".* length=65528( |$)' \
        | grep -vE 'log_id="9pds6tk6".* error=closed by this server: H3_DATAGRAM_ERROR: an unusable HTTP datagram: quarter stream id 1152921504606846976 exceeds ' || true)"
    if [ -n "$unexpected" ]; then
        echo "unexpected WARN/ERROR in $log:" >&2
        echo "$unexpected" >&2
        return 1
    fi

    echo "server log clean ($log)"
}

case "${1:-}" in
    prepare)
        work="${2:?usage: serve.sh prepare <workdir>}"
        mkdir -p "$work"
        prepare_certificate "$work"
        write_config "$work"
        ;;
    prepare-ech)
        work="${2:?usage: serve.sh prepare-ech <workdir> <volto>}"
        write_ech_config "$work" "${3:?usage: serve.sh prepare-ech <workdir> <volto>}"
        ;;
    prepare-shutdown)
        write_shutdown_config "${2:?usage: serve.sh prepare-shutdown <workdir>}"
        ;;
    wait)
        wait_until_ready "${2:?usage: serve.sh wait <logfile> <pid>}" \
            "${3:?usage: serve.sh wait <logfile> <pid>}"
        ;;
    check)
        check_log "${2:?usage: serve.sh check <logfile> [pid]}" "${3:-}"
        ;;
    *)
        echo "usage: serve.sh {prepare <workdir>|prepare-ech <workdir> <volto>|prepare-shutdown <workdir>|wait <logfile> <pid>|check <logfile> [pid]}" >&2
        exit 2
        ;;
esac
