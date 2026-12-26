#!/usr/bin/env bash
#
# One-shot installer for volto with a self-signed certificate.
#
# For the deployment where you do not want to own a domain: the certificate is
# generated here, on this machine, and the client is told to trust exactly that
# one certificate by its SHA-256 fingerprint. Surge calls this
# `server-cert-fingerprint-sha256`, and sing-box takes the same hash in base64
# as `certificate_sha256`. The report at the end prints a Surge policy line and
# a sing-box outbound with it.
#
# The fingerprint is then the clients' only trust anchor, and there is no
# revocation. The trade-off against the ACME path:
# docs/deployment.md#self-signed-with-fingerprint-pinning
#
# Safe to re-run: on a host that already has a config, the config, the
# certificate, the user, the binary and the unit are kept and the service is
# not restarted. --force regenerates the certificate and reloads the service;
# --replace-binary replaces the binary and the unit, after asking the new
# binary about the existing config, keeping .prev copies and rolling back if
# the service does not stay up.
#
# The config this generates is not installed until the volto binary has been
# asked whether it can load it (check_generated_config).
#
# --print-config and --check-config are the test seams: both stop after
# generating the config, neither needs root, and between them they put
# generate_config, verify_config and check_generated_config -- everything the
# install path decides the config on -- within reach of tests/it_installer/.
# VOLTO_INSTALL_ROOT prefixes every path this script installs into, so a
# temporary directory can stand in for /etc and /usr/local, the same way
# VOLTO_DEPLOY_ROOT works for deploy.sh. VOLTO_TTY replaces the terminal that
# --interactive asks on, for the same tests.

set -euo pipefail

# --- defaults ---------------------------------------------------------------

BINARY="${BINARY:-./target/release/volto}"
# Whether each value was given is remembered apart from the value: the old
# prompt asks for an unset name, --interactive asks for every value the
# command line and the environment left open, and a value given there must
# never be second-guessed.
SNI_GIVEN=0
[ -z "${SNI:-}" ] || SNI_GIVEN=1
SNI="${SNI:-volto.internal}"
PORT_GIVEN=0
[ -z "${PORT:-}" ] || PORT_GIVEN=1
PORT="${PORT:-443}"
USERNAME_GIVEN=0
[ -z "${USERNAME:-}" ] || USERNAME_GIVEN=1
USERNAME="${USERNAME:-surge}"
# Empty means generate one, so an empty password is one not given.
PASSWORD="${PASSWORD:-}"
# Empty means no ECH. Whether it was given is remembered apart from the value,
# so that an empty name on the command line is refused and not read as no ECH.
ECH_GIVEN=0
[ -z "${ECH_PUBLIC_NAME:-}" ] || ECH_GIVEN=1
ECH_PUBLIC_NAME="${ECH_PUBLIC_NAME:-}"
# The yes-or-no choices of a first install: 1 for yes and 0 for no. Empty is a
# choice nobody gave, which --interactive asks for and every other run takes
# as no, so each is tested as `= 1`.
ML_DSA="${ML_DSA:-}"
OBFUSCATION_KEY="${OBFUSCATION_KEY:-}"
FEC="${FEC:-}"
SESSION_AUTH="${SESSION_AUTH:-}"
SNI_GATE="${SNI_GATE:-}"
REQUIRE_ECH="${REQUIRE_ECH:-}"
# The key --obfuscation-key generates, once it has been generated.
OBFUSCATION_VALUE=""
INTERACTIVE=0
FORCE=0
REPLACE_BINARY=0
PRINT_CONFIG=0
CHECK_CONFIG=0

# volto's bound on a user-id (`logfmt::MAX_TOKEN`), repeated so the refusal
# comes before anything is installed. `tests/it_installer/` pins the two
# together.
MAX_USERNAME_BYTES=32

# Empty in every real run, so the paths below are the absolute ones; a test sets
# it to a temporary directory to relocate the whole install.
ROOT="${VOLTO_INSTALL_ROOT:-}"

CONF_DIR="$ROOT/etc/volto"
CONF="$CONF_DIR/config.toml"
CERT="$CONF_DIR/cert.pem"
KEY="$CONF_DIR/key.pem"
ECH_KEY="$CONF_DIR/ech.pem"
ML_DSA_CERT="$CONF_DIR/ml-dsa-cert.pem"
ML_DSA_KEY="$CONF_DIR/ml-dsa-key.pem"
SERVICE_NAME=volto
BIN="$ROOT/usr/local/bin/volto"
UNIT="$ROOT/etc/systemd/system/$SERVICE_NAME.service"
CERT_DAYS=3650

usage() {
    cat <<'USAGE'
Usage: sudo script/install-selfsigned.sh [options]

Installs volto with a freshly generated self-signed certificate, a systemd unit
and one user, then prints the Surge policy line and a sing-box outbound (for
sing-box 1.15.0 or newer) to paste into your client's config, and a bauta
configuration file when the config holds an obfuscation key.

Options:
  -b, --binary PATH    volto binary to install   (default: ./target/release/volto)
  -s, --sni NAME       certificate name and SNI; a host name: letters,
                       digits, hyphens and dots, not ending in a number.
                       When neither this nor $SNI is set and a kept config
                       sets expected_sni: the certificate's name that it
                       holds, else the first name of expected_sni. Otherwise
                       the first DNS
                       name of the certificate in place, kept or replaced;
                       else volto.internal on a first install, asked for by
                       --interactive or on stdin when that is a terminal.
                       With a config kept and no name found, stdin is asked
                       with no default, and a run that writes a certificate
                       stops without an answer. A name given or typed must
                       be in a kept config's expected_sni when that is set,
                       or the run stops before it changes anything
  -p, --port PORT      UDP port to listen on     (default: 443, and on a host
                       with a config the port that config listens on)
  -u, --username NAME  proxy username            (default: surge)
  -w, --password PASS  proxy password            (default: generated)
  -e, --ech-public-name NAME
                       also set up Encrypted Client Hello on a first install:
                       generate the ECH key /etc/volto/ech.pem with this public
                       name, point the config at it, and put ech-config on the
                       policy line and an ech object in the sing-box outbound.
                       The public name is the one name an observer still
                       sees, so choose a host name that says nothing about
                       this server. Needs volto 1.6.0 or newer
      --require-ech    also drop every handshake without ECH on a first install:
                       write require_ech = true under [security]. Needs
                       --ech-public-name. A client without the ech-config can
                       then not connect at all
      --sni-gate       also turn on the SNI gate on a first install: write
                       expected_sni with the certificate name under [security],
                       so the port answers only a client that sends that name
                       as SNI and looks closed to everybody else
      --ml-dsa         also generate an ML-DSA certificate for the certificate
                       name on a first install: /etc/volto/ml-dsa-cert.pem and
                       ml-dsa-key.pem, named by ml_dsa_cert and ml_dsa_key under
                       [server]. The report prints its pin for bauta. Needs
                       volto 2.4.0 or newer
      --obfuscation-key
                       also generate an obfuscation key on a first install and
                       write it as obfuscation_key under [server]. The report
                       prints a bauta configuration file with the key, since
                       bauta is the one client that uses it
      --fec            also turn on forward error correction on a first
                       install: write fec = true under [server], so a bauta
                       that holds the obfuscation key can ask for it. The
                       printed bauta configuration file then has fec = true,
                       and the report says what it costs. Needs
                       --obfuscation-key, because volto refuses fec without
                       an obfuscation key. Needs volto 2.5.0 or newer
      --session-auth   also turn on session authentication on a first install:
                       write session_auth = true under [server], so a bauta
                       that negotiates the setting authenticates once per QUIC
                       connection and gets RFC 9114 section 4.4 statuses on
                       failed TCP connects. Reloadable. Needs volto 2.9.0 or
                       newer
  -i, --interactive    on a first install, ask for every choice that neither
                       the options nor the environment gave, show the choices,
                       and ask before anything is written. The questions go
                       through the terminal (/dev/tty), so they work under
                       curl | bash too. On an installed host it asks none of
                       them, and the certificate name is still asked on stdin
                       as --sni says
  -f, --force          regenerate the certificate even if one exists, under
                       the name --sni gives, and reload the service so it
                       serves the new one
      --replace-binary on a host that already has /etc/volto/config.toml,
                       replace the installed binary and unit too: the new
                       binary is asked about the existing config first, the
                       old ones are kept as .prev, and the service is restarted
                       and rolled back if it does not stay up
      --print-config   print the config that would be generated, then exit
                       (changes nothing, needs no root; used by the test suite)
      --check-config   generate the config this run would install and ask the
                       volto binary whether it can load it, then exit (changes
                       nothing, needs no root, needs the certificate and key to
                       be in place already; used by the test suite)
  -h, --help           show this help

Every option can also be given as an environment variable: BINARY, SNI, PORT,
USERNAME, PASSWORD, ECH_PUBLIC_NAME, and ML_DSA, OBFUSCATION_KEY, FEC,
SESSION_AUTH, SNI_GATE and REQUIRE_ECH as 1 for yes or 0 for no. A 0 is a
choice given, so
--interactive does not ask for it. VOLTO_INSTALL_ROOT prefixes every path this
script installs into (/etc/volto, /etc/systemd/system, /usr/local/bin), and
VOLTO_TTY names a file --interactive reads its answers from and appends its
questions to in place of /dev/tty; both exist for the tests.

The username must not contain a colon (RFC 7617) and must be at most 32 bytes.
That bound is volto's, not this script's -- the binary refuses a longer user-id
at startup, and repeating it here only moves the complaint earlier. Neither the
username nor the password may contain " or \, which would need escaping in the
generated TOML and in the Surge policy line, or a control character. Neither
may contain a comma or whitespace, because the Surge policy line carries the
pair as `username=..., password=...`. Every other printable character is fine,
| and & included, and a generated password is never affected.

A password given with -w is on this script's command line, which every local
user can read while the run lasts (/proc/<pid>/cmdline), and sudo records that
command line in its log, where it stays. Leaving it out has one
generated, and PASSWORD exported in a root shell reaches the script without
being on any command line. The script itself never passes the password to
another program as an argument.

Before the generated config is installed, the volto binary is asked whether it
can load it (volto --check-config); if it cannot, nothing is written and the
binary's own complaint is printed. A volto too old to know that flag is not
asked, and the install goes ahead unchecked.

Re-running is safe: on a host that already has /etc/volto/config.toml, the
config file, the certificate, the user, the binary and the unit are kept as
they are, and the service is not restarted; a missing binary or unit is
installed. --force regenerates the certificate only; it never rewrites
config.toml, so edits you made there survive. Note that regenerating the
certificate changes the fingerprint, so every client has to be updated.
--replace-binary is the one way this script replaces an installed binary.
--ech-public-name, --require-ech, --sni-gate, --ml-dsa, --obfuscation-key,
--fec and --session-auth write nothing on such a host either: the run prints
the steps that add each to an existing config. --fec and --session-auth print
them only when the config does not set each already, and --fec needs
--obfuscation-key only when the config holds no obfuscation key. Once the
config names an ECH key, every run prints the policy line with its ech-config
and the sing-box outbound with its ech object. Once it holds an obfuscation
key, every run prints the bauta configuration file, with the ML-DSA pin when
the config names an ML-DSA certificate, and with fec = true when the config
sets it.
USAGE
}

die() {
    echo "error: $*" >&2
    exit 1
}

note() {
    echo "  $*"
}

# Says that the first-install option $1 wrote nothing on a host that has a
# config, and prints how to $2 by hand, one step per argument after it.
by_hand() {
    note "$1 writes nothing on a host that has a config. To $2:"
    shift 2
    local step
    for step in "$@"; do
        note "  $step"
    done
}

# Prints $1 as a JSON string (RFC 8259, section 7): a quotation mark and a
# backslash escaped, each control character as \u00XX, every other character
# as it is. Builtins only, for the reason generate_config gives: the password
# goes through here.
json_string() {
    local text="$1" out="" ch code i
    text="${text//\\/\\\\}"
    text="${text//\"/\\\"}"
    if [[ "$text" == *[[:cntrl:]]* ]]; then
        for ((i = 0; i < ${#text}; i++)); do
            ch="${text:i:1}"
            if [[ "$ch" == [[:cntrl:]] ]]; then
                printf -v code '\\u%04x' "'$ch"
                out+="$code"
            else
                out+="$ch"
            fi
        done
        text="$out"
    fi
    printf '"%s"' "$text"
}

# Whether $1 is a host name by this script's rule: dot-separated labels of
# ASCII letters, digits and inner hyphens, each at most 63 bytes, at most 253
# in all, and a last label that is not all digits, so no IPv4 address passes.
# In the C locale, so the ranges are ASCII and the length is in bytes.
is_host_name() {
    local LC_ALL=C
    local label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    [ "${#1}" -le 253 ] && [[ "$1" =~ ^($label\.)*$label$ ]] && ! [[ "${1##*.}" =~ ^[0-9]+$ ]]
}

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

# --- checks -----------------------------------------------------------------

# Each check_* function below accepts or refuses one value, its $1, or one
# choice. A refusal returns 1 and leaves the reason in PROBLEM. A value given
# as an option or in the environment that is refused ends the run with that
# reason (require); an answer to --interactive that is refused is asked for
# again with the same reason (show_problem).
require() {
    "$@" || die "$PROBLEM"
}

check_port() {
    case "$1" in
        ''|*[!0-9]*) PROBLEM="port must be a number, got: $1"; return 1 ;;
    esac
    # A number too large for the shell's integers makes both comparisons fail
    # with an error, which would pass the check, so the length is tested first.
    if [ "${#1}" -gt 5 ] || [ "$1" -lt 1 ] || [ "$1" -gt 65535 ]; then
        PROBLEM="port out of range: $1"
        return 1
    fi
    # The report prints the port as given into the sing-box outbound, and JSON
    # has no number with a leading zero.
    case "$1" in
        0*) PROBLEM="port must not start with a zero, got: $1"; return 1 ;;
    esac
}

# The certificate name goes into openssl's -subj and -addext arguments, into
# the printed policy line, and with --sni-gate into the config. A comma would
# add a second subjectAltName entry (an IP address among them) and a slash a
# subject field. So it must be a host name by our rule, which is_host_name
# states.
check_sni() {
    is_host_name "$1" && return 0
    PROBLEM="the certificate name must be a host name (letters, digits, hyphens and dots, not ending in a number), got: $1"
    return 1
}

# A name the key generator would refuse stops the run before the certificate
# is made. `volto ech-keygen` applies its own rule when it writes the key (RFC
# 9849, section 6.1.7); the second test below is the part of that rule the
# host-name rule does not have, a last label that reads as a hexadecimal
# number.
check_ech_public_name() {
    if is_host_name "$1" && ! [[ "${1##*.}" =~ ^0[xX][0-9A-Fa-f]*$ ]]; then
        return 0
    fi
    PROBLEM="the ECH public name must be a host name (letters, digits, hyphens and dots, not ending in a number), got: $1"
    return 1
}

# Rejects a username that the generated config or the Surge policy line could
# not carry as written.
check_username() {
    # A username with a colon cannot be expressed in HTTP Basic (RFC 7617), and
    # volto rejects one at startup. Catch it here, where the message can be
    # clearer.
    case "$1" in
        *:*) PROBLEM="username must not contain a colon (RFC 7617)"; return 1 ;;
        '')  PROBLEM="username must not be empty"; return 1 ;;
    esac
    # Bytes, not characters: ${#var} counts characters in some shells, and the
    # limit volto enforces is a byte length.
    if [ "$(printf %s "$1" | wc -c)" -gt "$MAX_USERNAME_BYTES" ]; then
        PROBLEM="username must be at most $MAX_USERNAME_BYTES bytes"
        return 1
    fi
    check_credential_characters "$1" || return 1
    # The Surge policy line carries the pair as `username=..., password=...` on
    # one line, so a comma or any whitespace cannot be expressed there.
    case "$1" in
        *[[:space:]]*|*,*) PROBLEM="username must not contain a comma or whitespace"; return 1 ;;
    esac
}

# Rejects a password that the generated config or the Surge policy line could
# not carry as written. An empty one is accepted: it is generated later.
check_password() {
    check_credential_characters "$1" || return 1
    case "$1" in
        *[[:space:]]*|*,*) PROBLEM="password must not contain a comma or whitespace"; return 1 ;;
    esac
}

# The characters neither credential may hold.
check_credential_characters() {
    case "$1" in
        # Both would need an escape in the double-quoted TOML string and in the
        # policy line printed at the end, and the report reads the pair back out
        # of the config by its quotes. Refused rather than escaped, so what is
        # installed and printed is exactly what was asked for.
        *'"'*|*\\*) PROBLEM="username and password must not contain quotes or backslashes"; return 1 ;;
        # A TOML basic string cannot carry them as written.
        *[[:cntrl:]]*) PROBLEM="username and password must not contain control characters"; return 1 ;;
    esac
}

# A yes-or-no choice from the environment, named by $1, is 1, 0 or unset. The
# value is not quoted back, because OBFUSCATION_KEY may hold a key somebody
# meant to pass, and this script generates the key itself.
check_choice() {
    case "${!1}" in
        '' | 0 | 1) ;;
        *) PROBLEM="$1 must be 1 or 0 when it is set"; return 1 ;;
    esac
}

# volto refuses require_ech without an ech_key (docs/configuration.md), so the
# combination is refused here, before anything is written.
check_require_ech() {
    if [ "$REQUIRE_ECH" != 1 ] || [ "$ECH_GIVEN" -eq 1 ]; then
        return 0
    fi
    PROBLEM="--require-ech needs --ech-public-name: without an ECH key every client would be dropped, so add --ech-public-name NAME"
    return 1
}

# volto refuses fec without an obfuscation_key (docs/configuration.md), so the
# combination is refused here, before anything is written, as --require-ech
# is without --ech-public-name. --fec does not generate the key itself: the
# key is a secret every bauta file then has to carry, and the run makes one
# only when it is asked for one. On a host that has a config, --fec only
# prints steps, and a key that config already holds is enough for them.
# CONF_HAS_OBFUSCATION_KEY is 0 until the kept config has been read.
CONF_HAS_OBFUSCATION_KEY=0
FEC_WITHOUT_KEY="--fec needs --obfuscation-key: volto refuses fec without an obfuscation key, so add --obfuscation-key"
check_fec() {
    if [ "$FEC" != 1 ] || [ "$OBFUSCATION_KEY" = 1 ] || [ "$CONF_HAS_OBFUSCATION_KEY" -eq 1 ]; then
        return 0
    fi
    PROBLEM="$FEC_WITHOUT_KEY"
    [ "${HAD_CONFIG:-0}" -eq 0 ] ||
        PROBLEM="--fec needs an obfuscation key, and this run found none in $CONF that it can read: it reads obfuscation_key = \"...\" at the start of its line, with the value in double quotes. volto refuses fec without a key, so add --obfuscation-key, which prints the steps that add one, or write the key in that form and run again"
    return 1
}

# A first install with --ech-public-name has $BINARY generate the key, and one
# with --ml-dsa the ML-DSA pair. A volto from before the subcommand cannot, and
# is refused before the certificate is made. The help text is read for a flag
# of the subcommand, the way ask_binary reads it for --check-config: an old
# binary may exit 0 on arguments it does not know.
check_ech_keygen() {
    [[ "$("$BINARY" ech-keygen --help 2>/dev/null || true)" == *--public-name* ]] && return 0
    PROBLEM="$BINARY has no ech-keygen subcommand, so it cannot generate an ECH key: --ech-public-name needs volto 1.6.0 or newer"
    return 1
}

check_ml_dsa_keygen() {
    [[ "$("$BINARY" ml-dsa-keygen --help 2>/dev/null || true)" == *--cert*--key* ]] && return 0
    PROBLEM="$BINARY has no ml-dsa-keygen subcommand, so it cannot generate an ML-DSA certificate: --ml-dsa needs volto 2.4.0 or newer"
    return 1
}

# --- arguments --------------------------------------------------------------

while [ $# -gt 0 ]; do
    case "$1" in
        -b|--binary)   [ $# -ge 2 ] || die "$1 needs a value"; BINARY="$2"; shift 2 ;;
        -s|--sni)      [ $# -ge 2 ] || die "$1 needs a value"; SNI="$2"; SNI_GIVEN=1; shift 2 ;;
        -p|--port)     [ $# -ge 2 ] || die "$1 needs a value"; PORT="$2"; PORT_GIVEN=1; shift 2 ;;
        -u|--username) [ $# -ge 2 ] || die "$1 needs a value"; USERNAME="$2"; USERNAME_GIVEN=1; shift 2 ;;
        -w|--password) [ $# -ge 2 ] || die "$1 needs a value"; PASSWORD="$2"; shift 2 ;;
        -e|--ech-public-name)
                       [ $# -ge 2 ] || die "$1 needs a value"
                       ECH_PUBLIC_NAME="$2"; ECH_GIVEN=1; shift 2 ;;
        --require-ech) REQUIRE_ECH=1; shift ;;
        --sni-gate)    SNI_GATE=1; shift ;;
        --ml-dsa)      ML_DSA=1; shift ;;
        --obfuscation-key) OBFUSCATION_KEY=1; shift ;;
        --fec)         FEC=1; shift ;;
        --session-auth) SESSION_AUTH=1; shift ;;
        -i|--interactive) INTERACTIVE=1; shift ;;
        -f|--force)    FORCE=1; shift ;;
        --replace-binary) REPLACE_BINARY=1; shift ;;
        --print-config) PRINT_CONFIG=1; shift ;;
        --check-config) CHECK_CONFIG=1; shift ;;
        -h|--help)     usage; exit 0 ;;
        *)             usage >&2; die "unknown option: $1" ;;
    esac
done

# --- sources ----------------------------------------------------------------

# The unit and the example config live next to this script.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
UNIT_SRC="$SCRIPT_DIR/masque.service"
EXAMPLE_SRC="$SCRIPT_DIR/config.example.toml"

# Derives the installed config from the shipped example, so the generated file
# keeps every comment explaining the keys it does not touch. Four lines are
# always replaced, each matched from the start of the line so a value cannot
# match a comment or the commented-out second user. Each first-install option
# that is on turns the example's commented line of its key into the value it
# sets: --ech-public-name `#ech_key`, --ml-dsa `#ml_dsa_cert` and
# `#ml_dsa_key`, --obfuscation-key `#obfuscation_key`, --fec `#fec`,
# --session-auth `#session_auth`, --sni-gate `#expected_sni` and --require-ech
# `#require_ech`.
#
# Shell builtins only, here and in verify_config: the password and the
# obfuscation key must never be an argument of another program, because every
# local user can read a process's arguments in /proc/<pid>/cmdline. `read`,
# `printf` and replace_if run inside this shell, and a value is written as
# data, so no character in it has a meaning to the generator.
generate_config() {
    local line
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            'listen = '*) printf 'listen = "0.0.0.0:%s"\n' "$PORT" ;;
            'cert = '*) printf 'cert = "%s"\n' "$CERT" ;;
            'key = '*) printf 'key = "%s"\n' "$KEY" ;;
            '  { username = '*)
                printf '  { username = "%s", password = "%s" },\n' "$USERNAME" "$PASSWORD" ;;
            '#ech_key = '*) replace_if "$ECH_GIVEN" "$line" "ech_key = \"$ECH_KEY\"" ;;
            '#ml_dsa_cert = '*) replace_if "$ML_DSA" "$line" "ml_dsa_cert = \"$ML_DSA_CERT\"" ;;
            '#ml_dsa_key = '*) replace_if "$ML_DSA" "$line" "ml_dsa_key = \"$ML_DSA_KEY\"" ;;
            '#obfuscation_key = '*)
                replace_if "$OBFUSCATION_KEY" "$line" "obfuscation_key = \"$OBFUSCATION_VALUE\"" ;;
            '#fec = '*) replace_if "$FEC" "$line" "fec = true" ;;
            '#session_auth = '*) replace_if "$SESSION_AUTH" "$line" "session_auth = true" ;;
            '#expected_sni = '*) replace_if "$SNI_GATE" "$line" "expected_sni = [\"$SNI\"]" ;;
            '#require_ech = '*) replace_if "$REQUIRE_ECH" "$line" "require_ech = true" ;;
            *) printf '%s\n' "$line" ;;
        esac
    done <"$EXAMPLE_SRC"
}

# Prints the line $3 when the choice $1 is 1, and the example's line $2 as it
# is otherwise.
replace_if() {
    if [ "$1" = 1 ]; then
        printf '%s\n' "$3"
    else
        printf '%s\n' "$2"
    fi
}

# Every replacement must have taken: a silent miss would leave the example's
# placeholder password in a live config, or install a config without a key an
# option asked for. The file is matched as text, with every quoted part of a
# pattern taken literally.
verify_config() {
    local text
    text=$'\n'"$(<"$1")"$'\n'
    [[ "$text" == *$'\n'"listen = \"0.0.0.0:$PORT\""$'\n'* ]] || die "failed to set listen in the config"
    [[ "$text" == *$'\n'"cert = \"$CERT\""$'\n'* ]] || die "failed to set cert in the config"
    [[ "$text" == *$'\n'"key = \"$KEY\""$'\n'* ]] || die "failed to set key in the config"
    [[ "$text" == *$'\n'"  { username = \"$USERNAME\", password = \"$PASSWORD\" },"$'\n'* ]] ||
        die "failed to set the user in the config"
    [ "$ECH_GIVEN" -eq 0 ] || [[ "$text" == *$'\n'"ech_key = \"$ECH_KEY\""$'\n'* ]] ||
        die "failed to set ech_key in the config"
    [ "$ML_DSA" != 1 ] || [[ "$text" == *$'\n'"ml_dsa_cert = \"$ML_DSA_CERT\""$'\n'"ml_dsa_key = \"$ML_DSA_KEY\""$'\n'* ]] ||
        die "failed to set ml_dsa_cert and ml_dsa_key in the config"
    [ "$OBFUSCATION_KEY" != 1 ] || [[ "$text" == *$'\n'"obfuscation_key = \"$OBFUSCATION_VALUE\""$'\n'* ]] ||
        die "failed to set obfuscation_key in the config"
    [ "$FEC" != 1 ] || [[ "$text" == *$'\n'"fec = true"$'\n'* ]] ||
        die "failed to set fec in the config"
    [ "$SESSION_AUTH" != 1 ] || [[ "$text" == *$'\n'"session_auth = true"$'\n'* ]] ||
        die "failed to set session_auth in the config"
    [ "$SNI_GATE" != 1 ] || [[ "$text" == *$'\n'"expected_sni = [\"$SNI\"]"$'\n'* ]] ||
        die "failed to set expected_sni in the config"
    [ "$REQUIRE_ECH" != 1 ] || [[ "$text" == *$'\n'"require_ech = true"$'\n'* ]] ||
        die "failed to set require_ech in the config"
    [[ "$text" != *'replace-me-with-something-long'* ]] ||
        die "the example placeholder password survived; refusing to install this config"
}

# Asks the volto binary whether it can load the config generated in $1, and ends
# the run when it cannot.
#
# verify_config above only checks that the substitutions landed. The rest
# of the file is the shipped example, and a binary older than one of its
# keys refuses the whole file (docs/configuration.md#version-compatibility). On a
# first install there is no running service to fall back to, so this is the
# moment to check. deploy.sh makes the same check on the update path
# (`check_config_with`); this is the first-install half of it.
#
# The temporary file is asked about rather than the installed one, so a refusal
# leaves no configuration behind and the service is never started on it.
# Installing first and checking after would write a config that the "already
# exists, keeping it" branch then keeps on every later run. The check cannot
# move any earlier: one of the rules being checked is that the certificate and
# key the file names exist and are files, and the certificate is generated a few
# lines above. A binary too old to be asked leaves the run as it was before the
# check existed.
check_generated_config() {
    ask_binary "$1"
    case "$ASK_VERDICT" in
        loads) note "the generated config loads on this volto" ;;
        unasked) note "this volto predates --check-config, so the generated config goes in unchecked" ;;
        *)
            {
                echo "==> volto cannot load the config this install would write"
                echo "$ASK_OUTPUT"
                note "no configuration was written and the service was not started"
                note "the position above is a line of $EXAMPLE_SRC, which is this"
                note "config with the values of this run substituted into it"
                note "(docs/configuration.md, version compatibility, says which key arrived when)"
            } >&2
            die "refusing to install a config volto cannot load"
            ;;
    esac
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

# Asks $BINARY whether it can load the config file $1. Sets ASK_VERDICT to
# `loads`, `refuses`, or `unasked` for a binary too old to know the flag, and
# ASK_OUTPUT to the binary's own message, which the caller prints on stderr: it
# names the line and the column but not the key, because a parse error redacts
# every quoted segment, which can be a password.
#
# The flag is looked for in the binary's --help first, for the reason
# deploy.sh's check_config_with gives. A binary the shell cannot execute at all
# (exit 126 for wrong architecture or kernel ENOEXEC, or 127 for a missing
# interpreter) is refused immediately instead of being treated as predating
# --check-config, matching deploy.sh's check_config_with. The binary is asked
# with the RUST_LOG the installed unit sets when there is one
# (read_unit_rust_log), as deploy.sh asks it, and without RUST_LOG otherwise.
ASK_VERDICT=""
ASK_OUTPUT=""
ask_binary() {
    local help status=0

    ASK_OUTPUT=""
    help="$("$BINARY" --help 2>&1)" || status=$?
    case "$status" in
        0) ;;
        126 | 127)
            {
                echo "==> $BINARY cannot be executed on this host"
                [ -z "$help" ] || echo "$help"
            } >&2
            die "refusing to install $BINARY: its binary cannot be executed here"
            ;;
        *) help="" ;;
    esac
    case "$help" in
        *--check-config*) ;;
        *) ASK_VERDICT=unasked; return 0 ;;
    esac
    read_unit_rust_log
    case "$UNIT_RUST_LOG_STATE" in
        found) note "asking with the RUST_LOG the $SERVICE_NAME unit sets: $UNIT_RUST_LOG" ;;
        unreadable) note "the $SERVICE_NAME unit's RUST_LOG was not checked: systemd's quoting of it cannot be read safely here" ;;
    esac
    if ASK_OUTPUT="$(check_config_as_the_unit "$BINARY" "$1" 2>&1)"; then
        ASK_VERDICT=loads
    else
        ASK_VERDICT=refuses
    fi
}

# Asks $BINARY about the config this host already has, before a run that
# replaces the installed binary, and ends the run when it cannot load it. The
# same question deploy.sh asks before its swap (check_config_with).
check_existing_config() {
    ask_binary "$CONF"
    case "$ASK_VERDICT" in
        loads) note "$CONF loads on this volto" ;;
        unasked) note "this volto predates --check-config, so it cannot be asked about $CONF" ;;
        *)
            {
                echo "==> volto cannot load $CONF"
                echo "$ASK_OUTPUT"
                note "nothing was installed; the binary, the unit and the service are as they were"
                note "the position above names the line to comment out in $CONF"
                note "(docs/configuration.md, version compatibility, says which key arrived when)"
                if [ "$UNIT_RUST_LOG_STATE" = found ]; then
                    note "a refusal that names RUST_LOG is the $SERVICE_NAME unit's RUST_LOG=$UNIT_RUST_LOG,"
                    note "not $CONF: change it in the unit's drop-in (docs/deployment.md, RUST_LOG)"
                fi
            } >&2
            die "refusing to install $BINARY over a config it cannot load"
            ;;
    esac
}

# Every value given is checked here, before the preflight, for two reasons.
# Both flags that stop after generating a config reach that generation, and a
# config naming a value the install path would refuse must not be printed or
# loaded as if it were installable. And --interactive asks its questions only
# after the values it does not ask for have passed.
require check_port "$PORT"
[ "$SNI_GIVEN" -eq 0 ] || require check_sni "$SNI"
[ "$ECH_GIVEN" -eq 0 ] || require check_ech_public_name "$ECH_PUBLIC_NAME"
require check_username "$USERNAME"
require check_password "$PASSWORD"
for choice in ML_DSA OBFUSCATION_KEY FEC SESSION_AUTH SNI_GATE REQUIRE_ECH; do
    require check_choice "$choice"
done
# An interactive run may still be given the ECH public name, so it makes this
# check once its questions are answered.
[ "$INTERACTIVE" -eq 1 ] || require check_require_ech
# --fec is checked here only for the two flags below, which generate a new
# config. An install run makes the check once it knows whether the host has a
# config, because a key that config holds is enough there.
if [ "$PRINT_CONFIG" -eq 1 ] || [ "$CHECK_CONFIG" -eq 1 ]; then
    require check_fec
fi

# A new obfuscation key, base64 of exactly 32 random bytes, which is what the
# server takes (docs/configuration.md#obfuscation). Into OBFUSCATION_VALUE
# without a subshell, so a failure ends the run.
generate_obfuscation_key() {
    OBFUSCATION_VALUE="$(openssl rand -base64 32)" ||
        die "openssl failed to generate the obfuscation key"
    [[ "$OBFUSCATION_VALUE" =~ ^[A-Za-z0-9+/]{43}=$ ]] ||
        die "openssl printed an obfuscation key that is not base64 of 32 bytes"
}

# Both flags below stop after the config has been generated, and both reach it
# through the same temporary file the install path writes. That is what puts
# generate_config, verify_config and check_generated_config within reach of the
# test suite, which cannot run the rest of the script.
if [ "$PRINT_CONFIG" -eq 1 ] || [ "$CHECK_CONFIG" -eq 1 ]; then
    [ "$INTERACTIVE" -eq 0 ] ||
        die "--interactive asks the questions of an install; --print-config and --check-config take the choices as options"
    [ -f "$EXAMPLE_SRC" ] || die "missing $EXAMPLE_SRC"
    [ -n "$PASSWORD" ] || PASSWORD="$(openssl rand -base64 18)"
    [ "$OBFUSCATION_KEY" != 1 ] || generate_obfuscation_key

    tmp="$(mktemp)"
    # shellcheck disable=SC2064  # $tmp must expand now, not at trap time.
    trap "rm -f '$tmp'" EXIT
    generate_config >"$tmp"
    verify_config "$tmp"

    [ "$PRINT_CONFIG" -eq 0 ] || cat "$tmp"

    if [ "$CHECK_CONFIG" -eq 1 ]; then
        # The binary is needed here and only here: --print-config never runs it,
        # which is why it works in a checkout with nothing built.
        [ -f "$BINARY" ] || die "no volto binary at $BINARY -- pass --binary PATH (a release tarball unpacks it as ./volto) or build it first: cargo build --release"
        [ -x "$BINARY" ] || die "$BINARY is not executable"
        check_generated_config "$tmp"
    fi

    exit 0
fi

# --- preflight --------------------------------------------------------------

[ "$(id -u)" -eq 0 ] || die "must run as root (try: sudo $0)"

command -v apt-get >/dev/null 2>&1 ||
    die "this script targets Debian/Ubuntu; install manually elsewhere (see docs/deployment.md)"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
command -v openssl >/dev/null 2>&1 || die "openssl is required (apt install openssl)"

# Every value given was checked above, before the flags branch. Both of those
# paths stop after generating a config, so the checks cannot wait until here.

[ -f "$BINARY" ] || die "no volto binary at $BINARY -- pass --binary PATH (a release tarball unpacks it as ./volto) or build it first: cargo build --release"
[ -x "$BINARY" ] || die "$BINARY is not executable"

[ -f "$UNIT_SRC" ] || die "missing $UNIT_SRC"
[ -f "$EXAMPLE_SRC" ] || die "missing $EXAMPLE_SRC"

# A host with a config is a configured host: its binary and unit are replaced
# only when they are missing or --replace-binary asks for it. Whether the new
# binary can load the config that is already here is asked now, before
# anything on the host changes, so a refusal leaves the host as it was.
HAD_CONFIG=0
[ ! -f "$CONF" ] || HAD_CONFIG=1
PLACE_BINARY=1
PLACE_UNIT=1
if [ "$HAD_CONFIG" -eq 1 ] && [ "$REPLACE_BINARY" -eq 0 ]; then
    [ ! -x "$BIN" ] || PLACE_BINARY=0
    [ ! -f "$UNIT" ] || PLACE_UNIT=0
fi
if [ "$HAD_CONFIG" -eq 1 ] && [ "$PLACE_BINARY" -eq 1 ]; then
    check_existing_config
fi

# Sets CONF_VALUE to the quoted value of the key $1 on the first line of the
# config that sets it, or to nothing, read the way the user line is. A
# commented line starts with `#` and does not match, and a key whose name ends
# in $1, such as `ech_previous_key` for `ech_key`, does not either. The one
# form read is the bare key at the start of its line and a value in double
# quotes, which is the form config.example.toml and this script write. Three
# spellings TOML also takes read as no value, and are left so: a value in
# single quotes, a literal string; a quoted key, such as "ech_key"; and a
# dotted key, such as server.ech_key above the tables. An escape in the value
# is kept as written, not decoded.
conf_string() {
    local line pattern="^[[:space:]]*$1[[:space:]]*=[[:space:]]*\"([^\"]*)\""
    CONF_VALUE=""
    while IFS= read -r line || [ -n "$line" ]; do
        if [[ "$line" =~ $pattern ]]; then
            CONF_VALUE="${BASH_REMATCH[1]}"
            return 0
        fi
    done <"$CONF" || true
}

# No run rewrites a config, so on a host that has one the firewall opens and the
# report names the port it listens on, unless --port or PORT names another.
if [ "$HAD_CONFIG" -eq 1 ] && [ "$PORT_GIVEN" -eq 0 ]; then
    conf_string listen
    PORT="${CONF_VALUE##*:}"
    check_port "$PORT" || die "the listen line of $CONF gives no port this run" \
        "can read -- pass the port it listens on with --port"
fi

# Sets CONF_VALUE to true or false, the value of the key $1 on the first line
# of the config that sets it to one of the two, or to nothing. A commented
# line does not match, and a key whose name only starts or ends with $1 does
# not either. A comment after the value is allowed. The one form read is the
# bare key at the start of its line, which is the form config.example.toml and
# this script write. Two spellings TOML also takes read as no value, and are
# left so: a quoted key, such as "fec" = true, and a dotted key, such as
# server.fec = true above the tables. The table is not checked: volto refuses
# a key in a table that does not have it, so a config it loads has the key in
# its own table only.
conf_bool() {
    local line pattern="^[[:space:]]*$1[[:space:]]*=[[:space:]]*(true|false)[[:space:]]*(#.*)?$"
    CONF_VALUE=""
    while IFS= read -r line || [ -n "$line" ]; do
        if [[ "$line" =~ $pattern ]]; then
            CONF_VALUE="${BASH_REMATCH[1]}"
            return 0
        fi
    done <"$CONF" || true
}

# What a kept config says for --fec and --session-auth: CONF_FEC is 1 when it
# sets fec = true, CONF_SESSION_AUTH is 1 when it sets session_auth = true, and
# CONF_HAS_OBFUSCATION_KEY is 1 when it holds an obfuscation key.
CONF_FEC=0
CONF_SESSION_AUTH=0
if [ "$HAD_CONFIG" -eq 1 ]; then
    conf_bool fec
    [ "$CONF_VALUE" != true ] || CONF_FEC=1
    conf_bool session_auth
    [ "$CONF_VALUE" != true ] || CONF_SESSION_AUTH=1
    conf_string obfuscation_key
    [ -z "$CONF_VALUE" ] || CONF_HAS_OBFUSCATION_KEY=1
fi

# Whether this run keeps the certificate pair, decided once: the name below and
# the certificate step both act on it.
KEEP_CERT=0
if [ -f "$CERT" ] && [ -f "$KEY" ] && [ "$FORCE" -eq 0 ]; then
    KEEP_CERT=1
fi

# Whether the line $1 has the word expected_sni where a key stands: before
# the line's first `=`, or after a `{` that opens an inline table. A mention
# after a `#` that starts a comment, or in a value after the first `=`, is no
# key, so a comment or a password that holds the word is passed over. The
# `=`, `#` and `{` that count are those outside double and single quotes.
names_the_key() {
    local LC_ALL=C
    local line="$1" rest="$1" before at=0 i c quote="" eq=-1 hash=-1 brace=-1
    for ((i = 0; i < ${#line}; i++)); do
        c="${line:i:1}"
        if [ -n "$quote" ]; then
            if [ "$quote" = '"' ] && [ "$c" = "\\" ]; then
                i=$((i + 1))
            elif [ "$c" = "$quote" ]; then
                quote=""
            fi
            continue
        fi
        case "$c" in
            '"' | "'") quote="$c" ;;
            '=') [ "$eq" -ge 0 ] || eq=$i ;;
            '{') [ "$brace" -ge 0 ] || brace=$i ;;
            '#') hash=$i; break ;;
        esac
    done
    while [[ "$rest" == *expected_sni* ]]; do
        before="${rest%%expected_sni*}"
        at=$((at + ${#before}))
        [ "$hash" -lt 0 ] || [ "$at" -lt "$hash" ] || return 1
        [ "$eq" -ge 0 ] && [ "$at" -gt "$eq" ] || return 0
        [ "$brace" -lt 0 ] || [ "$brace" -gt "$at" ] || return 0
        at=$((at + 12))
        rest="${line:at}"
    done
    return 1
}

# Reads expected_sni out of the kept config into CONF_SNI, one name per
# element, and sets CONF_SNI_STATE: `absent` when no line sets it, `empty` for
# an empty array, `set` when it holds names, and `unreadable` for any form
# this function does not read with certainty. The form read is the one
# config.example.toml and --sni-gate write: the key at the start of its line,
# and an array of double-quoted names without escapes, on one line or over
# several, with a `#` comment at the end of a line, which holds no `]` unless
# it follows the closing one. Only a line that names the key counts (names_the_key). A
# literal string, an escape, a quoted or dotted key, an inline table, or any
# other text after the closing `]` is unreadable, rather than guessed at. Two
# spellings are read wrongly, and are left so: a key written with an escape,
# such as "expected\u005fsni", reads as absent, so the run goes as it did
# before the installer read the key; and a multi-line string value that
# holds a line shaped like the key reads as that key, which needs a config
# nobody writes by accident, on a host whose owner wrote it. Read in the C
# locale, so a character is a byte.
read_expected_sni() {
    local LC_ALL=C
    local line text="" found=0 i c entry expect=open rest
    CONF_SNI=()
    CONF_SNI_STATE=absent
    while IFS= read -r line || [ -n "$line" ]; do
        if [ "$found" -eq 0 ]; then
            [[ "$line" == *expected_sni* ]] || continue
            names_the_key "$line" || continue
            if [[ ! "$line" =~ ^[[:space:]]*expected_sni[[:space:]]*=(.*)$ ]]; then
                CONF_SNI_STATE=unreadable
                return 0
            fi
            found=1
            line="${BASH_REMATCH[1]}"
        fi
        text+="$line"$'\n'
        # A host name holds no `]`, so the first one ends the array, and a
        # `]` inside a quoted value is refused below with it.
        [[ "$line" != *']'* ]] || break
    done <"$CONF"
    [ "$found" -eq 1 ] || return 0
    CONF_SNI_STATE=unreadable
    for ((i = 0; i < ${#text}; i++)); do
        c="${text:i:1}"
        case "$expect:$c" in
            *:' ' | *:$'\t' | *:$'\r' | *:$'\n') ;;
            open:'[') expect=item ;;
            item:'#' | next:'#')
                rest="${text:i}"
                rest="${rest%%$'\n'*}"
                i=$((i + ${#rest} - 1))
                ;;
            item:'"')
                rest="${text:i+1}"
                [[ "$rest" == *'"'* ]] || return 0
                entry="${rest%%\"*}"
                [[ "$entry" != *[\\$'\n']* ]] || return 0
                CONF_SNI+=("$entry")
                i=$((i + ${#entry} + 1))
                expect=next
                ;;
            next:',') expect=item ;;
            item:']' | next:']')
                rest="${text:i+1}"
                rest="${rest%%$'\n'*}"
                [[ "$rest" =~ ^[[:space:]]*(#.*)?$ ]] || return 0
                CONF_SNI_STATE=empty
                [ "${#CONF_SNI[@]}" -eq 0 ] || CONF_SNI_STATE="set"
                return 0
                ;;
            *) return 0 ;;
        esac
    done
}

CONF_SNI=()
CONF_SNI_STATE=absent
[ "$HAD_CONFIG" -eq 0 ] || read_expected_sni

# Whether expected_sni holds the name $1, as the gate matches names: ASCII
# case ignored, and one trailing dot.
in_expected_sni() {
    local LC_ALL=C
    local name="${1%.}" entry
    [ "$CONF_SNI_STATE" = set ] || return 1
    for entry in "${CONF_SNI[@]}"; do
        entry="${entry%.}"
        [ "${entry,,}" != "${name,,}" ] || return 0
    done
    return 1
}

# Sets CERT_NAME to a DNS name of the subjectAltName of $CERT that check_sni
# accepts, or to nothing when the file is missing or has none: the first such
# name that expected_sni holds, since the gate answers only those, and
# otherwise the first such name. CERT_NAME_HELD says which. CERT_NAMES keeps
# every DNS name, for cert_carries, and CERT_READ is 1 when openssl could read
# the file as a certificate. The entries are split at commas by `read`,
# which evaluates nothing it reads. An empty line is skipped, since bash
# before 4.4 takes the expansion of an empty array for an unbound variable
# under `set -u`.
cert_name() {
    local line entry entries
    CERT_NAME=""
    CERT_NAME_HELD=0
    CERT_NAMES=()
    CERT_READ=0
    [ -f "$CERT" ] || return 0
    ! openssl x509 -in "$CERT" -noout 2>/dev/null || CERT_READ=1
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        IFS=, read -r -a entries <<<"$line"
        for entry in "${entries[@]}"; do
            entry="${entry#"${entry%%[![:space:]]*}"}"
            [[ "$entry" == DNS:* ]] || continue
            entry="${entry#DNS:}"
            CERT_NAMES+=("$entry")
            check_sni "$entry" || continue
            if in_expected_sni "$entry" && [ "$CERT_NAME_HELD" -eq 0 ]; then
                CERT_NAME="$entry"
                CERT_NAME_HELD=1
            fi
            [ -n "$CERT_NAME" ] || CERT_NAME="$entry"
        done
    done < <(openssl x509 -in "$CERT" -noout -ext subjectAltName 2>/dev/null || true)
}

# Whether $CERT carries the name $1, judged the way the server judges it in
# names_not_covered (src/tls.rs), which hands the name with one trailing dot
# taken off to webpki's check of the certificate's DNS names. Followed here:
# ASCII case is ignored; a DNS name that ends in a dot covers nothing; a
# wildcard is a first label that is exactly `*`, followed by at least two
# labels, and it stands for exactly one non-empty label. So `*.a.example`
# covers `b.a.example` but neither `a.example` nor `c.b.a.example`, and
# `*.example` covers nothing.
cert_carries() {
    local LC_ALL=C
    local name="${1%.}" entry
    name="${name,,}"
    for entry in "${CERT_NAMES[@]+"${CERT_NAMES[@]}"}"; do
        entry="${entry,,}"
        [[ "$entry" != *. ]] || continue
        if [[ "$entry" != '*.'* ]]; then
            [ "$entry" != "$name" ] || return 0
            continue
        fi
        entry="${entry#\*.}"
        [[ "$entry" == *.* ]] || continue
        [[ "$entry" != *'*'* ]] || continue
        [[ "$name" == [!.]*.* ]] || continue
        [ "${name#*.}" != "$entry" ] || return 0
    done
    return 1
}

# The name of this run's certificate and of the clients' SNI, by one rule for
# a run given none with --sni or SNI. With a kept config whose expected_sni
# names hosts, the gate decides which names are answered, so the name is one
# of them: the certificate's name that the gate holds (cert_name), else the
# gate's first name that check_sni accepts once one trailing dot is taken
# off. A kept certificate need not carry
# it, since the printed client lines pin the certificate by its fingerprint.
# Otherwise, in this order: a DNS name on the certificate in place, whether
# this run keeps it or replaces it, and for any reason it replaces it; else,
# with a config or a certificate kept, no name, which a terminal is asked for
# below; else, on a first install that writes both, the default, which a
# terminal may change below. A name given is taken as given. Sets SNI,
# SNI_FROM (given, typed, certificate, gate, default or unknown), SNI_KNOWN
# (0 while the name is unknown), SNI_SOURCE, which the report prints after the
# name, NAME_MISSING, which says why a name is unknown, and GATE_HOSTS, 1 when
# expected_sni holds a name check_sni accepts that way. A name learned here sets
# SNI_GIVEN, so nothing asks for another: the certificate or the config
# already holds it.
resolve_name() {
    local role="which this run replaced" entry gate_name=""
    [ "$KEEP_CERT" -eq 0 ] || role="which this run kept"
    SNI_KNOWN=1
    NAME_MISSING=""
    GATE_HOSTS=0
    if [ "$CONF_SNI_STATE" = set ]; then
        for entry in "${CONF_SNI[@]}"; do
            # The gate ignores one trailing dot (in_expected_sni), and the
            # certificate takes none.
            entry="${entry%.}"
            check_sni "$entry" || continue
            GATE_HOSTS=1
            gate_name="$entry"
            break
        done
    fi
    cert_name
    if [ "$SNI_GIVEN" -eq 1 ]; then
        SNI_FROM=given
        SNI_SOURCE="given with --sni or SNI"
        return 0
    fi
    if [ "$CERT_NAME_HELD" -eq 1 ]; then
        SNI="$CERT_NAME"
        SNI_FROM=certificate
        SNI_GIVEN=1
        SNI_SOURCE="the first DNS name of $CERT that expected_sni holds, $role"
        return 0
    fi
    NAME_MISSING="$CERT has no DNS name this run accepts"
    if [ -f "$CERT" ]; then
        [ "$CERT_READ" -eq 1 ] || NAME_MISSING="$CERT could not be read"
    elif [ -e "$CERT" ] || [ -L "$CERT" ]; then
        NAME_MISSING="$CERT is not a regular file"
    else
        NAME_MISSING="there is no $CERT"
    fi
    if [ "$GATE_HOSTS" -eq 1 ]; then
        SNI="$gate_name"
        SNI_FROM=gate
        SNI_GIVEN=1
        [ -z "$CERT_NAME" ] || NAME_MISSING="$CERT, $role, carries none of its names"
        SNI_SOURCE="the first name of expected_sni in $CONF, since $NAME_MISSING"
        return 0
    fi
    if [ -n "$CERT_NAME" ]; then
        SNI="$CERT_NAME"
        SNI_FROM=certificate
        SNI_GIVEN=1
        SNI_SOURCE="the first DNS name of $CERT, $role"
        return 0
    fi
    if [ "$HAD_CONFIG" -eq 1 ]; then
        case "$CONF_SNI_STATE" in
            unreadable) NAME_MISSING+=", and expected_sni in $CONF is in a form this run cannot read" ;;
            set) NAME_MISSING+=", and expected_sni in $CONF names no host this run accepts" ;;
            *) NAME_MISSING+=", and $CONF sets no expected_sni" ;;
        esac
    fi
    if [ "$HAD_CONFIG" -eq 1 ] || [ "$KEEP_CERT" -eq 1 ]; then
        SNI="<unknown>"
        SNI_FROM=unknown
        SNI_KNOWN=0
        SNI_SOURCE="$NAME_MISSING"
        return 0
    fi
    SNI_FROM=default
    SNI_SOURCE="the default, since $NAME_MISSING"
}
resolve_name

# --- choices ----------------------------------------------------------------

# Takes the name $1 that a prompt was answered with, and says so in the
# report, with the reason no name was known when none was.
take_sni() {
    SNI="$1"
    SNI_FROM=typed
    if [ "$SNI_KNOWN" -eq 1 ]; then
        SNI_SOURCE="typed at the prompt"
    else
        SNI_SOURCE="typed at the prompt, since $NAME_MISSING"
    fi
    SNI_KNOWN=1
}

# Yes or no, for the summary.
yes_no() {
    if [ "$1" = 1 ]; then echo yes; else echo no; fi
}

# The questions of --interactive, for every choice of a first install that the
# options and the environment left open, then the summary and the question
# whether to go on. Each answer is checked as the option would be, and asked
# for again with the same reason when it is refused. The answers set the same
# variables the options set, so the run after this is the one the options
# would have made.
ask_choices() {
    open_terminal
    printf '%s\n' "==> questions for the install; Enter takes the default in brackets" >&4
    if [ "$SNI_GIVEN" -eq 0 ]; then
        local about="The name on the certificate. Clients send it as SNI. It need not resolve."
        local default="$SNI"
        # Only a kept certificate leaves a first install without a name, and
        # an unknown name is no answer check_sni takes, so it is offered as no
        # default.
        if [ "$SNI_KNOWN" -eq 0 ]; then
            default=""
            about="The name the clients send as SNI. $NAME_MISSING, and this run keeps it, so it gives no name."
        fi
        until ask "$about" "Certificate name (SNI)" "$default" && check_sni "$ANSWER"; do show_problem; done
        [ "$ANSWER" = "$default" ] || take_sni "$ANSWER"
        SNI_GIVEN=1
    fi
    if [ "$PORT_GIVEN" -eq 0 ]; then
        until ask "The UDP port the server listens on." \
            "UDP port" "$PORT" && check_port "$ANSWER"; do show_problem; done
        PORT="$ANSWER"
    fi
    if [ "$USERNAME_GIVEN" -eq 0 ]; then
        until ask "The name clients log in with." \
            "Username" "$USERNAME" && check_username "$ANSWER"; do show_problem; done
        USERNAME="$ANSWER"
    fi
    if [ -z "$PASSWORD" ]; then
        until ask -s "The password clients log in with. Enter or the word generated makes one. What you type is not shown." \
            "Password" generated "" && check_password "$ANSWER"; do show_problem; done
        PASSWORD="$ANSWER"
    fi
    if [ "$ECH_GIVEN" -eq 0 ]; then
        until ask "With ECH an observer sees this public name and not the certificate name. Enter or the word none sets up no ECH." \
            "ECH public name" none "" && check_ech_answer "$ANSWER"; do show_problem; done
        if [ -n "$ANSWER" ]; then
            ECH_PUBLIC_NAME="$ANSWER"
            ECH_GIVEN=1
        fi
    fi
    if [ "$ECH_GIVEN" -eq 1 ] && [ -z "$REQUIRE_ECH" ]; then
        until ask "Drop every handshake without ECH. A client then needs the ech-config to connect." \
            "Require ECH?" no && check_yes_no "$ANSWER"; do show_problem; done
        REQUIRE_ECH="$ANSWER"
    fi
    if [ -z "$SNI_GATE" ]; then
        until ask "Answer only clients that send the certificate name as SNI. To anyone else the port looks closed." \
            "Turn on the SNI gate?" no && check_yes_no "$ANSWER"; do show_problem; done
        SNI_GATE="$ANSWER"
    fi
    if [ -z "$ML_DSA" ]; then
        until ask "Also make an ML-DSA certificate, which a bauta client can pin in place of the classical one." \
            "Generate an ML-DSA certificate?" no && check_ml_dsa_answer "$ANSWER"; do show_problem; done
        ML_DSA="$ANSWER"
    fi
    if [ -z "$OBFUSCATION_KEY" ]; then
        until ask "Make a key that keeps bauta's datagrams from looking like QUIC. Only bauta uses it." \
            "Generate an obfuscation key?" no && check_obfuscation_answer "$ANSWER"; do show_problem; done
        OBFUSCATION_KEY="$ANSWER"
    fi
    if [ "$OBFUSCATION_KEY" = 1 ] && [ -z "$FEC" ]; then
        until ask "Let a bauta that holds the key ask for forward error correction, which sends repair datagrams from which lost ones are rebuilt." \
            "Turn on forward error correction?" no && check_yes_no "$ANSWER"; do show_problem; done
        FEC="$ANSWER"
    fi
    if [ -z "$SESSION_AUTH" ]; then
        until ask "Let a bauta that negotiates it authenticate once per QUIC connection and get HTTP error statuses on failed TCP connects." \
            "Turn on session authentication?" no && check_yes_no "$ANSWER"; do show_problem; done
        SESSION_AUTH="$ANSWER"
    fi

    {
        echo
        echo "==> the install will use:"
        note "certificate name: $SNI"
        note "UDP port:         $PORT"
        note "username:         $USERNAME"
        if [ -n "$PASSWORD" ]; then
            note "password:         as typed"
        else
            note "password:         generated"
        fi
        note "ECH public name:  ${ECH_PUBLIC_NAME:-none}"
        note "require ECH:      $(yes_no "$REQUIRE_ECH")"
        note "SNI gate:         $(yes_no "$SNI_GATE")"
        note "ML-DSA pair:      $(yes_no "$ML_DSA")"
        note "obfuscation key:  $(yes_no "$OBFUSCATION_KEY")"
        note "FEC:              $(yes_no "$FEC")"
        note "session auth:     $(yes_no "$SESSION_AUTH")"
    } >&4
    until ask "" "Install with these choices?" yes && check_yes_no "$ANSWER"; do show_problem; done
    [ "$ANSWER" -eq 1 ] || die "nothing was installed: the choices were not confirmed"
}

# The answer to the ECH question: empty for no ECH, which --require-ech given
# beside --interactive refuses, or a public name the binary can make a key for.
check_ech_answer() {
    if [ -z "$1" ]; then
        check_require_ech
    else
        check_ech_public_name "$1" && check_ech_keygen
    fi
}

# The answer to the ML-DSA question: a yes needs a binary that can make the
# pair.
check_ml_dsa_answer() {
    check_yes_no "$1" || return 1
    [ "$ANSWER" -eq 0 ] || check_ml_dsa_keygen
}

# The answer to the obfuscation key question: a no, which --fec given beside
# --interactive refuses, or a yes.
check_obfuscation_answer() {
    check_yes_no "$1" || return 1
    [ "$ANSWER" -eq 1 ] || [ "$FEC" != 1 ] || {
        PROBLEM="$FEC_WITHOUT_KEY"
        return 1
    }
}

# --fec needs an obfuscation key. The check is made here, before any question,
# unless an answer can still give the key: on an interactive first install
# that was given no choice for the key, the key question is asked, and its
# answer is checked as it is given (check_obfuscation_answer).
if [ "$INTERACTIVE" -eq 0 ] || [ "$HAD_CONFIG" -eq 1 ] || [ -n "$OBFUSCATION_KEY" ]; then
    require check_fec
fi

# The questions come here: after the checks that need no answer, so a run that
# would be refused is refused before anything is asked, and before anything is
# written. The configuration is written on a first install only, so a host
# that has one is asked none of them.
if [ "$INTERACTIVE" -eq 1 ]; then
    if [ "$HAD_CONFIG" -eq 1 ] && [ "$SNI_GIVEN" -eq 0 ] && [ -t 0 ]; then
        # The test of the prompt for the certificate name below, which asks on
        # every run from a terminal that was given no name.
        note "--interactive asks none of its questions here: $CONF exists, and no run rewrites it"
        note "the certificate name is still asked below, because stdin is a terminal and neither --sni, SNI, the certificate nor the config gave one"
    elif [ "$HAD_CONFIG" -eq 1 ]; then
        note "--interactive asks nothing here: $CONF exists, and no run rewrites it"
    else
        ask_choices
    fi
fi

# After the questions, so an answered run is checked the way a run with the
# same options is.
require check_require_ech
require check_fec
if [ "$HAD_CONFIG" -eq 0 ]; then
    [ "$ECH_GIVEN" -eq 0 ] || require check_ech_keygen
    [ "$ML_DSA" != 1 ] || require check_ml_dsa_keygen
fi

# A run with no terminal on stdout is the update timer's (its output goes to
# the journal) or another program's. Where the config is missing on a host that
# already has a binary or a unit, generating a password would replace the one
# every client uses, and the new one would be printed nowhere (see the report).
# So such a run is refused unless the password is given.
if [ "$HAD_CONFIG" -eq 0 ] && [ -z "$PASSWORD" ] && [ ! -t 1 ] &&
    { [ -e "$BIN" ] || [ -e "$UNIT" ]; }; then
    die "$CONF is missing on a host that already has $BIN or $UNIT, and this run has no terminal: a generated password would replace the one the clients use without anybody seeing it -- run this from a terminal, or set PASSWORD"
fi

# --- certificate name -------------------------------------------------------

# The name goes into the certificate (CN and SAN) and has to match what the
# client sends as `sni=`, so it is worth asking for rather than defaulting
# silently. Only when a human is there to answer: with no terminal (cloud-init,
# CI, a pipe) the default stands and the run remains non-interactive. For a
# certificate whose name is unknown the prompt offers no default, since a
# default is not the name on it, and an empty answer leaves the name unknown.
if [ "$SNI_GIVEN" -eq 0 ] && [ -t 0 ]; then
    answer=""
    if [ "$SNI_KNOWN" -eq 1 ]; then
        read -r -p "Certificate domain/SNI [$SNI]: " answer || answer=""
    elif [ "$KEEP_CERT" -eq 1 ]; then
        read -r -p "Certificate domain/SNI, the name the clients send: " answer || answer=""
    else
        read -r -p "Certificate domain/SNI for the new certificate, the name the clients send: " answer || answer=""
    fi
    [ -z "$answer" ] || take_sni "$answer"
fi

# A given name was checked with the other values, and an answered one by
# ask_choices; this check is for the name typed at the prompt above, and for
# the default.
[ "$SNI_KNOWN" -eq 0 ] || require check_sni "$SNI"

# A gate that names no host this run accepts leaves no name it answers, so
# a new certificate under a name given or typed would only be refused below.
# The way out is in the config.
GATE_NO_HOST="expected_sni in $CONF holds no name this run accepts as a host name, so this run has no name for the new certificate that the SNI gate answers -- write the name the clients send as SNI into expected_sni in $CONF and run again"

# A new certificate beside a kept config needs a name, and a default would be
# a name no client sends.
if [ "$SNI_KNOWN" -eq 0 ] && [ "$KEEP_CERT" -eq 0 ]; then
    [ "$CONF_SNI_STATE" != set ] || die "$GATE_NO_HOST"
    die "$NAME_MISSING, and the new certificate needs a name -- pass the name the clients send as SNI with --sni"
fi

# The new config and the client lines need the name the clients send, and a
# default would be a name no client sends.
[ "$SNI_KNOWN" -eq 1 ] || [ "$HAD_CONFIG" -eq 1 ] ||
    die "$NAME_MISSING, and this run keeps it, so the new $CONF has no name -- pass the name the clients send as SNI with --sni"

# The invariant a kept config sets for the name: when its expected_sni names
# hosts, a name given with --sni or SNI, or typed at a prompt, is one of them,
# so the gate answers the clients given the report's line. A name learned in
# resolve_name is one of them already, except where the gate names no host
# this run accepts. Checked once, here, before the first write. A kept config
# is never rewritten, so a name outside it stops the run, which names both and
# the two ways out. A gate that names no host this run accepts stops a run
# that writes a certificate, and a run that keeps it says so. A form of
# expected_sni this run cannot read stops a run that writes a certificate,
# since nothing then shows that the gate answers the new name. A run that
# keeps the certificate changes no name, so it only says that it could not
# check.
check_name_invariant() {
    local held
    [ "$HAD_CONFIG" -eq 1 ] || return 0
    case "$CONF_SNI_STATE" in
        set)
            [ "$SNI_KNOWN" -eq 0 ] || ! in_expected_sni "$SNI" || return 0
            if [ "$GATE_HOSTS" -eq 0 ] && [ "$SNI_FROM" != given ] && [ "$SNI_FROM" != typed ]; then
                [ "$KEEP_CERT" -eq 1 ] || die "$GATE_NO_HOST"
                note "expected_sni in $CONF holds no name this run accepts as a host name, so the name of $CERT, which this run keeps, was not checked against it"
                return 0
            fi
            held="$(printf '"%s", ' "${CONF_SNI[@]}")"
            held="${held%, }"
            if [ "$KEEP_CERT" -eq 1 ]; then
                die "the name $SNI of this run is not in expected_sni = [$held] of $CONF, so the SNI gate would refuse every client given this run's line -- pass a name the config holds with --sni, or add $SNI to expected_sni in $CONF and run again"
            fi
            die "the name $SNI that this run would put on the new certificate is not in expected_sni = [$held] of $CONF, so the SNI gate would refuse every client that sends it -- pass a name the config holds with --sni, or add $SNI to expected_sni in $CONF and run again"
            ;;
        unreadable)
            if [ "$KEEP_CERT" -eq 0 ]; then
                # The way on names the form this run reads, for a key that is
                # already there, and never asks for a gate a host lacks.
                local ways="write that line in the one form this run reads, expected_sni = [\"name\", ...] at the start of its line under [security], one double-quoted name per entry and nothing after the ], and run again"
                [ "$FORCE" -eq 0 ] || [ ! -f "$CERT" ] || [ ! -f "$KEY" ] ||
                    ways+=", or run without --force, which keeps the certificate and goes on without this check"
                die "expected_sni in $CONF is written in a form this run cannot read, so it cannot check the name $SNI of the new certificate against it -- $ways"
            fi
            note "expected_sni in $CONF is in a form this run cannot read, so the name $SNI was not checked against it"
            ;;
    esac
}
check_name_invariant

# A kept certificate need not carry the name the clients send, because the
# client lines of the report pin it by its fingerprint. A client that checks
# the name against the certificate refuses it, so the report says when it
# does not carry the name.
# A certificate openssl could not read is not said to lack the name, only to
# be unreadable.
NAME_OFF_CERT=0
if [ "$KEEP_CERT" -eq 1 ] && [ "$SNI_KNOWN" -eq 1 ]; then
    if [ "$CERT_READ" -eq 0 ]; then
        NAME_OFF_CERT=2
    elif ! cert_carries "$SNI"; then
        NAME_OFF_CERT=1
    fi
fi

# What a step by hand puts where the name goes. An unknown name is no name a
# step may print, so the step says which name belongs there.
SNI_STEP="$SNI"
[ "$SNI_KNOWN" -eq 1 ] || SNI_STEP="<the name on $CERT>"

echo "==> installing volto (self-signed, sni=$SNI, port=$PORT)"

# --- user and directories ---------------------------------------------------

if id -u volto >/dev/null 2>&1; then
    note "system user 'volto' already exists, keeping it"
else
    useradd --system --no-create-home --shell /usr/sbin/nologin volto
    note "created system user 'volto'"
fi

# /etc/volto belongs to root, and the service reads it through its group:
# root:volto 0750 for the directory, 0640 for the config and the key, 0644 for
# the certificate. The service user can then add, rename or remove nothing in
# it, so a name this script checks below still names the same file when root
# writes, renames, chowns or chmods it. Older releases made the directory
# and its files the service user's; the chown and chmod here move a
# directory from that layout, and deploy.sh moves the rest of its files.
install -d -m 0750 "$CONF_DIR"
chown root:volto "$CONF_DIR"
chmod 0750 "$CONF_DIR"

# Ends the run when the name $1 is anything but missing or a regular file with
# one link. `test -f`, `chown` and `chmod` follow a symbolic link, and openssl
# writes through one, so a link planted while the service user still owned the
# directory would turn the steps below into changes to the file it points at.
refuse_unsafe_entry() {
    [ ! -L "$1" ] || die "$1 is a symbolic link; refusing to use it (put the file itself there)"
    [ -e "$1" ] || return 0
    [ -f "$1" ] || die "$1 is not a regular file; refusing to use it"
    [ -z "$(find "$1" -prune -links +1)" ] ||
        die "$1 has more than one hard link; refusing to use it (copy it to a file of its own)"
}
for entry in "$CERT" "$KEY" "$CONF"; do
    refuse_unsafe_entry "$entry"
done

# --- certificate ------------------------------------------------------------

# Puts back whatever the certificate swap had moved, removes the new pair, then
# ends the run.
#
# Armed as an ERR trap over the four renames of the swap and the ownership and
# mode that follow them, and disarmed after the chmod block. Without it `set -e`
# ends the run with the configured pair split, or with the new pair in place and
# the key still root:root and mode 0600 from openssl's umask, which the next
# restart cannot read. Armed on INT, TERM and HUP over the same steps, with the
# argument `interrupted`, because a signal there splits the pair the same way.
# Its first line ignores those signals and PIPE, for the reasons deploy.sh's
# put_back gives.
# A failure at the key backup leaves the old key with no certificate. A failure
# at either move into place leaves the new certificate, or no certificate,
# beside the old key's backup. The running service keeps the pair it loaded, so
# the next restart is what fails.
#
# The moves are undone in reverse order. The old certificate replaces the new
# one in a single rename, so the certificate path is not left empty while there
# is an old certificate to restore.
restore_previous_pair() {
    trap '' INT TERM HUP PIPE
    trap - ERR
    local restored="" removed="" outcome=failed
    [ "${1:-}" != interrupted ] || outcome="was interrupted"

    # A new file with no previous one to give way to is removed. Leaving a new
    # key behind would put it beside a restored certificate it does not match,
    # or leave half a pair after a first install.
    #
    # The swap names each backup and marks each placement before its rename,
    # so a signal right after a rename finds it recorded. The files are looked
    # for here, so a rename that failed or never ran is not taken as done.
    if [ -n "$key_backup" ] && [ -e "$key_backup" ]; then
        if mv -f "$key_backup" "$KEY"; then
            restored="$KEY"
        fi
    elif [ -z "$key_backup" ] && [ "$key_placed" -eq 1 ] && [ -e "$KEY" ]; then
        if rm -f "$KEY"; then
            removed="$KEY"
        fi
    fi
    if [ -n "$cert_backup" ] && [ -e "$cert_backup" ]; then
        if mv -f "$cert_backup" "$CERT"; then
            restored="$CERT${restored:+ and $restored}"
        fi
    elif [ -z "$cert_backup" ] && [ "$cert_placed" -eq 1 ] && [ -e "$CERT" ]; then
        if rm -f "$CERT"; then
            removed="$CERT${removed:+ and $removed}"
        fi
    fi
    rm -f "$CERT.new" "$KEY.new"

    if [ -n "$restored" ] && [ -n "$removed" ]; then
        die "installing the new certificate $outcome; restored the previous $restored and removed the new $removed"
    elif [ -n "$restored" ]; then
        die "installing the new certificate $outcome; restored the previous $restored"
    elif [ -n "$removed" ]; then
        die "installing the new certificate $outcome; there was no previous pair to restore, and removed the new $removed"
    fi
    die "installing the new certificate $outcome before anything was moved into place"
}

CERT_CHANGED=0
if [ "$KEEP_CERT" -eq 1 ]; then
    note "certificate already exists, keeping it (use --force to regenerate)"
else
    CERT_CHANGED=1
    # The new pair is written beside the old one and moved into place only after
    # openssl has succeeded. A renewal that fails -- a full filesystem, a
    # provider that will not initialize, an extension this openssl does not know
    # -- therefore leaves the configured paths holding the pair that already
    # worked, which is the pair the next restart has to load.
    #
    # EC P-384: a smaller handshake than RSA, supported by every TLS 1.3
    # client, and the curve to use for certificates until post-quantum
    # signatures are deployed. `-sha384` signs it with the hash that pairs with
    # the curve; openssl's default is SHA-256 whatever the key.
    # The SAN is what actually gets matched -- a bare CN has not been accepted for
    # years -- so it must be present even though the name is fictional.
    #
    # keyUsage names digitalSignature alone. RFC 8446 section 4.4.2.2: "the
    # digitalSignature bit MUST be set if the Key Usage extension is present".
    # keyEncipherment is the bit for RSA key transport, which an EC key cannot
    # perform.
    #
    # `umask 077` in a subshell around the generation: openssl creates -keyout
    # with the process umask, so without it the new key is world-readable from
    # its creation until the chmod below. The subshell keeps the umask off the
    # rest of the script.
    #
    # One timestamp for both backups, so the pair keeps a name that says it is a
    # pair. Every name the swap writes is cleared or checked first, for the
    # reason refuse_unsafe_entry gives.
    stamp="$(date +%Y%m%d%H%M%S)"
    rm -f "$CERT.new" "$KEY.new"
    for entry in "$CERT.$stamp.bak" "$KEY.$stamp.bak"; do
        if [ -e "$entry" ] || [ -L "$entry" ]; then
            die "$entry already exists; refusing to overwrite it"
        fi
    done
    (
        umask 077
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha384 \
            -keyout "$KEY.new" -out "$CERT.new" \
            -days "$CERT_DAYS" -nodes \
            -subj "/CN=$SNI" \
            -addext "subjectAltName=DNS:$SNI" \
            -addext "basicConstraints=critical,CA:FALSE" \
            -addext "keyUsage=critical,digitalSignature" \
            -addext "extendedKeyUsage=serverAuth" \
            >/dev/null 2>&1
    ) || {
        rm -f "$CERT.new" "$KEY.new"
        die "openssl failed to generate the certificate; the previous certificate and key are untouched at $CERT and $KEY"
    }

    # What restore_previous_pair needs to know about how far the swap got.
    cert_backup=""
    key_backup=""
    cert_placed=0
    key_placed=0
    trap restore_previous_pair ERR
    trap 'restore_previous_pair interrupted' INT TERM HUP

    # The key is backed up whenever it exists, with a certificate or without
    # one, so the rollback has a backup for every file it finds at the key path
    # and removes only a key this run placed.
    if [ -f "$CERT" ]; then
        cert_backup="$CERT.$stamp.bak"
        mv "$CERT" "$cert_backup"
    fi
    if [ -f "$KEY" ]; then
        key_backup="$KEY.$stamp.bak"
        mv "$KEY" "$key_backup"
    fi
    if [ -n "$cert_backup" ]; then
        note "backed up the previous certificate to $cert_backup"
    elif [ -n "$key_backup" ]; then
        note "backed up the previous key to $key_backup"
    fi

    cert_placed=1
    mv "$CERT.new" "$CERT"
    key_placed=1
    mv "$KEY.new" "$KEY"

    note "generated a self-signed certificate for $SNI, valid $CERT_DAYS days"
fi

chown root:volto "$CERT" "$KEY"
chmod 0644 "$CERT"
chmod 0640 "$KEY"
# The transaction is complete. restore_previous_pair removes the new pair and
# restores the old one, so a kept-certificate run armed no trap and disarms
# nothing here.
trap - ERR INT TERM HUP

# --- configuration ----------------------------------------------------------

if [ -f "$CONF" ]; then
    note "$CONF already exists, keeping it (edit it by hand if you need changes)"
    # Its content is kept; its owner and mode become those of the new layout.
    chown root:volto "$CONF"
    chmod 0640 "$CONF"
    # Each first-install option is then a set of steps to make by hand: what
    # the option does to a new config, as commands for this one.
    if [ "$ECH_GIVEN" -eq 1 ]; then
        by_hand --ech-public-name "add ECH to it" \
            "volto ech-keygen --public-name $ECH_PUBLIC_NAME --out $ECH_KEY" \
            "chgrp volto $ECH_KEY && chmod 0640 $ECH_KEY" \
            "set ech_key = \"$ECH_KEY\" under [server] in $CONF" \
            "systemctl reload $SERVICE_NAME"
        note "then run this script again: it prints the policy line with ech-config"
    fi
    if [ "$REQUIRE_ECH" = 1 ]; then
        by_hand --require-ech "drop every handshake without ECH, once every client has the ech-config" \
            "set require_ech = true under [security] in $CONF (it needs ech_key)" \
            "systemctl reload $SERVICE_NAME"
    fi
    if [ "$SNI_GATE" = 1 ]; then
        by_hand --sni-gate "turn on the SNI gate, once every client sends $SNI_STEP as SNI" \
            "set expected_sni = [\"$SNI_STEP\"] under [security] in $CONF" \
            "systemctl reload $SERVICE_NAME"
    fi
    if [ "$ML_DSA" = 1 ]; then
        by_hand --ml-dsa "add an ML-DSA certificate to it" \
            "volto ml-dsa-keygen --name $SNI_STEP --cert $ML_DSA_CERT --key $ML_DSA_KEY" \
            "set ml_dsa_cert = \"$ML_DSA_CERT\" and ml_dsa_key = \"$ML_DSA_KEY\" under [server] in $CONF" \
            "systemctl reload $SERVICE_NAME"
        note "then run this script again: it prints the ML-DSA pin with the bauta configuration file"
    fi
    if [ "$OBFUSCATION_KEY" = 1 ]; then
        by_hand --obfuscation-key "add an obfuscation key to it" \
            "set obfuscation_key = \"<the output of: openssl rand -base64 32>\" under [server] in $CONF" \
            "systemctl restart $SERVICE_NAME (a reload does not change the key)"
        note "then run this script again: it prints the bauta configuration file with the key"
    fi
    # fec is read at startup only, as the obfuscation key is, so the steps
    # restart the service. A config that sets it already needs no step.
    if [ "$FEC" = 1 ] && [ "$CONF_FEC" -eq 1 ]; then
        note "--fec: $CONF sets fec = true already, so there is nothing to add"
    elif [ "$FEC" = 1 ]; then
        by_hand --fec "turn on forward error correction for a bauta that asks for it" \
            "set fec = true under [server] in $CONF (it needs obfuscation_key)" \
            "systemctl restart $SERVICE_NAME (a reload does not change fec)"
        note "then run this script again: it prints the bauta configuration file with fec = true"
    fi
    if [ "$SESSION_AUTH" = 1 ] && [ "$CONF_SESSION_AUTH" -eq 1 ]; then
        note "--session-auth: $CONF sets session_auth = true already, so there is nothing to add"
    elif [ "$SESSION_AUTH" = 1 ]; then
        by_hand --session-auth "turn on session authentication for a bauta that negotiates it" \
            "set session_auth = true under [server] in $CONF" \
            "systemctl reload $SERVICE_NAME"
    fi
else
    [ -n "$PASSWORD" ] || PASSWORD="$(openssl rand -base64 18)"
    [ "$OBFUSCATION_KEY" != 1 ] || generate_obfuscation_key

    # The ECH key comes before the config, because the config names it and the
    # binary is asked below whether it can load that config. A key file left by
    # an earlier run that stopped after this step is kept, as the certificate
    # is. The list ech-keygen prints is discarded here: the report prints it,
    # and only to a terminal.
    if [ "$ECH_GIVEN" -eq 1 ]; then
        refuse_unsafe_entry "$ECH_KEY"
        if [ -f "$ECH_KEY" ]; then
            note "ECH key already exists, keeping it with the public name it was made with"
        else
            "$BINARY" ech-keygen --public-name "$ECH_PUBLIC_NAME" --out "$ECH_KEY" >/dev/null ||
                die "volto ech-keygen could not write $ECH_KEY; no configuration was written"
            note "generated an ECH key with the public name $ECH_PUBLIC_NAME"
        fi
        chown root:volto "$ECH_KEY"
        chmod 0640 "$ECH_KEY"
    elif [ -f "$ECH_KEY" ]; then
        # A config deleted to be regenerated, on a host that had ECH: the new
        # file would leave the key unused, and every client that sends ECH out.
        note "$ECH_KEY exists and the new config will not name it, so ECH is off;"
        note "run with --ech-public-name to keep that key in use (the key keeps its own name)"
    fi

    # The ML-DSA pair comes before the config for the same reason, and a pair
    # left by an earlier run is kept the same way. ml-dsa-keygen never replaces
    # a file, so with only one of the two in place it refuses, and the run ends
    # here. The fingerprint it prints is discarded: the report reads it out of
    # the certificate, on this run and on every later one.
    if [ "$ML_DSA" = 1 ]; then
        refuse_unsafe_entry "$ML_DSA_CERT"
        refuse_unsafe_entry "$ML_DSA_KEY"
        if [ -f "$ML_DSA_CERT" ] && [ -f "$ML_DSA_KEY" ]; then
            note "ML-DSA certificate already exists, keeping it with the name it was made for"
        else
            "$BINARY" ml-dsa-keygen --name "$SNI" --cert "$ML_DSA_CERT" --key "$ML_DSA_KEY" >/dev/null ||
                die "volto ml-dsa-keygen could not write $ML_DSA_CERT and $ML_DSA_KEY; no configuration was written"
            note "generated an ML-DSA certificate for $SNI"
        fi
        chown root:volto "$ML_DSA_CERT" "$ML_DSA_KEY"
        chmod 0644 "$ML_DSA_CERT"
        chmod 0640 "$ML_DSA_KEY"
    fi

    tmp="$(mktemp)"
    rm -f "$CONF.new"
    cleanup_config_stage() {
        rm -f "$tmp" "$CONF.new"
    }
    trap cleanup_config_stage EXIT

    generate_config >"$tmp"
    verify_config "$tmp"
    # Last thing before the file becomes this host's configuration, and after
    # the certificate exists -- one of the rules the binary checks is that the
    # paths in the file exist and are files.
    check_generated_config "$tmp"

    install -o root -g volto -m 0640 "$tmp" "$CONF.new"
    mv -f "$CONF.new" "$CONF"
    rm -f "$tmp"
    trap - EXIT
    note "wrote $CONF"
fi

# --- binary, unit and service -----------------------------------------------

# Puts back the binary and unit this run kept as .prev, reloads systemd, runs
# `systemctl $1`, then ends the run. The ERR trap of the swap below calls it
# with `start`, the health check with `restart`, and the signal traps of the
# swap with `start` or `restart` and `interrupted`, as deploy.sh's put_back
# does, for the reasons given there. Its first line ignores INT, TERM, HUP and
# PIPE, as there.
#
# As in deploy.sh, a run that replaced the binary puts the unit back only
# together with the binary: a unit's .prev without a binary's, from a host
# whose binary was not executable, would put the new binary under the old unit.
put_back() {
    trap '' INT TERM HUP PIPE
    trap - ERR
    local restored="" outcome=failed
    [ "${2:-}" != interrupted ] || outcome="was interrupted"

    rm -f "$BIN.new" "$UNIT.new"
    if [ "$PLACE_BINARY" -eq 1 ]; then
        if [ -f "$BIN.prev" ] && install -m 0755 "$BIN.prev" "$BIN.new" && mv -f "$BIN.new" "$BIN"; then
            restored="binary"
            if [ -f "$UNIT.prev" ] && install -m 0644 "$UNIT.prev" "$UNIT.new" && mv -f "$UNIT.new" "$UNIT"; then
                restored="binary and unit"
            fi
        fi
    fi
    systemctl daemon-reload || true
    systemctl "$1" "$SERVICE_NAME" || true

    [ -n "$restored" ] ||
        die "replacing the binary and unit $outcome and there was nothing to restore -- see: journalctl -u $SERVICE_NAME -e"
    die "replacing the binary and unit $outcome; restored the previous $restored -- see: journalctl -u $SERVICE_NAME -e"
}

if [ "$HAD_CONFIG" -eq 1 ] && [ "$PLACE_BINARY" -eq 0 ] && [ "$PLACE_UNIT" -eq 0 ]; then
    note "kept the installed binary and unit (--replace-binary replaces them)"
    # A reload makes the running service read the new certificate, and keeps
    # every established tunnel. A service that failed is started instead: one
    # that refused a file at its start exits with status 78, which the unit does
    # not restart after (RestartPreventExitStatus=), so without this start a
    # certificate made to replace a refused one would not be served. A service
    # stopped by hand reads inactive, not failed, and stays stopped.
    if [ "$CERT_CHANGED" -eq 1 ] && systemctl is-active --quiet "$SERVICE_NAME"; then
        systemctl reload "$SERVICE_NAME"
        note "reloaded $SERVICE_NAME, which serves the new certificate from now on"
    elif [ "$CERT_CHANGED" -eq 1 ] && systemctl is-failed --quiet "$SERVICE_NAME"; then
        systemctl start "$SERVICE_NAME" ||
            note "systemctl start $SERVICE_NAME failed; the report follows, then the run fails"
    fi
elif [ "$HAD_CONFIG" -eq 1 ]; then
    # A configured host: the files being replaced are kept as .prev first, as
    # deploy.sh keeps them, and put back if the service does not come up. A
    # .prev left by an earlier run is removed, so it is never restored as if
    # it were what this run replaced.
    rm -f "$BIN.prev" "$UNIT.prev" "$BIN.new" "$UNIT.new"
    if [ "$PLACE_BINARY" -eq 1 ] && [ -x "$BIN" ]; then
        install -m 0755 "$BIN" "$BIN.prev"
        note "previous binary kept at $BIN.prev"
    fi
    if [ "$PLACE_UNIT" -eq 1 ] && [ -f "$UNIT" ]; then
        install -m 0644 "$UNIT" "$UNIT.prev"
        note "previous unit kept at $UNIT.prev"
    fi
    # The commands are written out here rather than in a function, because
    # this script does not set -E and a function would not inherit the trap.
    # A signal until the health check passes runs put_back too: with `start`
    # until the restart or start is issued, with `restart` from then on.
    trap 'put_back start' ERR
    trap 'put_back start interrupted' INT TERM HUP
    if [ "$PLACE_BINARY" -eq 1 ]; then
        install -m 0755 "$BINARY" "$BIN.new"
        mv -f "$BIN.new" "$BIN"
        note "installed $("$BIN" --version 2>/dev/null || echo volto) to $BIN"
    fi
    # The unit goes in as the binary does, beside its target and renamed over
    # it, so systemd never parses a partial copy.
    if [ "$PLACE_UNIT" -eq 1 ]; then
        install -m 0644 "$UNIT_SRC" "$UNIT.new"
        mv -f "$UNIT.new" "$UNIT"
    fi
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
    trap 'put_back restart interrupted' INT TERM HUP
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        systemctl restart "$SERVICE_NAME"
    else
        systemctl start "$SERVICE_NAME"
    fi
    # A command inside `if` does not fire the trap, so a service that came up
    # and then died reaches the else branch.
    sleep 3
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        trap - ERR INT TERM HUP
    else
        put_back restart
    fi
else
    # A first install, or a host whose config was deleted: the config was just
    # generated and asked about with this binary, so the binary and unit go in
    # with it and no previous copy is kept.
    install -m 0755 "$BINARY" "$BIN.new"
    mv -f "$BIN.new" "$BIN"
    note "installed $("$BIN" --version 2>/dev/null || echo volto) to $BIN"
    install -m 0644 "$UNIT_SRC" "$UNIT.new"
    mv -f "$UNIT.new" "$UNIT"
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true

    # Under Type=notify a start fails at once when the binary cannot be executed
    # (a noexec mount, the wrong architecture), and when the server exits or
    # never reports ready within TimeoutStartSec. That failure must not end the
    # run here: the report below prints the fingerprint and the policy line,
    # which are the point of a first install, and then fails the run on the
    # service's status.
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        systemctl restart "$SERVICE_NAME" ||
            note "systemctl restart $SERVICE_NAME failed; the report follows, then the run fails"
    else
        systemctl start "$SERVICE_NAME" ||
            note "systemctl start $SERVICE_NAME failed; the report follows, then the run fails"
    fi
fi

# --- firewall ---------------------------------------------------------------

# ufw translates its status line through gettext, and sudo on Ubuntu sets the
# system locale from /etc/default/locale, so on a host whose locale is not
# English an active ufw would read as none and the port would stay closed.
# Python's gettext, which ufw uses, takes the first of LANGUAGE, LC_ALL,
# LC_MESSAGES and LANG that is set and not empty, so LANGUAGE is emptied and
# LC_ALL set to C to get the English line. The status is read whole into a
# variable: `grep -q` on a pipe stops reading at its first match, and ufw,
# writing a rule set larger than the pipe holds, then dies on the closed pipe,
# which pipefail would read as no active ufw.
ufw_status=""
if command -v ufw >/dev/null 2>&1; then
    ufw_status="$(LANGUAGE='' LC_ALL=C ufw status 2>/dev/null || true)"
fi
if [[ $'\n'"$ufw_status" == *$'\n''Status: active'* ]]; then
    ufw allow "$PORT/udp" >/dev/null
    note "ufw: allowed $PORT/udp"
else
    note "no active ufw detected -- open UDP $PORT yourself if a firewall is in the way"
fi

# --- report -----------------------------------------------------------------

sleep 1
status="$(systemctl is-active "$SERVICE_NAME" 2>/dev/null || true)"

# Every substitution from here to the end of the report ends in `|| true`, and
# each has a fallback value. Under `set -euo pipefail` the exit status of a plain
# assignment is the command substitution's, and pipefail makes a pipeline fail
# when any stage does, so a failing `openssl x509`, `hostname` or a `grep` with no
# match would end the script here. By this point the certificate has been
# regenerated and the service restarted, so that exit is silent, prints no
# fingerprint, and lands exactly when every client's pinned fingerprint has just
# gone stale. The report is the point of a re-run.
fingerprint="$(openssl x509 -in "$CERT" -noout -fingerprint -sha256 || true)"
expiry="$(openssl x509 -in "$CERT" -noout -enddate | cut -d= -f2 || true)"
[ -n "$fingerprint" ] || fingerprint="<unknown>"
[ -n "$expiry" ] || expiry="<unknown>"

# Only for the pasteable policy line; the operator substitutes the real address if
# this box is behind a relay.
address="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
[ -n "$address" ] || address="<server-ip>"

# The password is read back out of the config so a re-run prints the one actually
# in force rather than a freshly generated one that was never installed. Read
# with builtins, for the reason generate_config gives. Nothing matches a config
# whose user line was hand-edited into another spelling, or one with
# `users = []`, and the documentation invites both; an unreadable line prints as
# <unknown> and says so rather than ending the run.
conf_username=""
conf_password=""
user_line='\{ username = "([^"]*)", password = "([^"]*)" \}'
while IFS= read -r line || [ -n "$line" ]; do
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    if [[ "$line" =~ $user_line ]]; then
        conf_username="${BASH_REMATCH[1]}"
        conf_password="${BASH_REMATCH[2]}"
        break
    fi
done <"$CONF" || true
if [ -z "$conf_username" ] || [ -z "$conf_password" ]; then
    note "no '{ username = ..., password = ... }' entry could be read out of $CONF;"
    note "the policy line below names the credential as <unknown>"
    [ -n "$conf_username" ] || conf_username="<unknown>"
    [ -n "$conf_password" ] || conf_password="<unknown>"
fi

# The ECH key the config names, if it names one. The list itself is as private
# as the password, so the installed binary is asked for it only when a terminal
# will show it. Anything but a base64 value, which an installed binary from
# before `ech-config` or an unreadable key file gives, prints as the command
# that produces the list.
conf_string ech_key
conf_ech_key="$CONF_VALUE"
ech_part=""
if [ -n "$conf_ech_key" ]; then
    ech_list=""
    [ ! -t 1 ] || ech_list="$("$BIN" ech-config "$conf_ech_key" 2>/dev/null || true)"
    [[ "$ech_list" =~ ^[A-Za-z0-9+/]+=*$ ]] || ech_list="<run: volto ech-config $conf_ech_key>"
    ech_part="ech-config=$ech_list, "
fi

# The ML-DSA certificate the config names, for its pin. openssl reads the
# certificate without using its key, so a version that does not know ML-DSA
# prints the fingerprint too.
conf_string ml_dsa_cert
ml_dsa_fingerprint=""
if [ -n "$CONF_VALUE" ]; then
    ml_dsa_fingerprint="$(openssl x509 -in "$CONF_VALUE" -noout -fingerprint -sha256 2>/dev/null || true)"
    [ -n "$ml_dsa_fingerprint" ] || ml_dsa_fingerprint="<unknown>"
fi

# The obfuscation key the config holds. It is as private as the password, so it
# is printed under the same rule. A value that is not the base64 of 32 bytes,
# from a config edited by hand, is a pointer to the config as well.
conf_string obfuscation_key
conf_obfuscation_key="$CONF_VALUE"

# Whether the config turns forward error correction on, for the summary and
# the bauta file. The summary's second line is a sentence of
# docs/configuration.md, Forward error correction, word for word.
conf_bool fec
conf_fec="$CONF_VALUE"
conf_bool session_auth
conf_session_auth="$CONF_VALUE"

echo
echo "==> done"
echo "service:     $SERVICE_NAME is $status  (journalctl -u $SERVICE_NAME -f)"
echo "certificate: $fingerprint"
echo "expires:     $expiry"
echo "name:        $SNI  ($SNI_SOURCE)"
case "$NAME_OFF_CERT" in
    1) echo "             $CERT does not carry this name, so the lines below suit a client that pins the certificate by its fingerprint, and a client that checks the name against the certificate would refuse it." ;;
    2) echo "             $CERT could not be read, so this run cannot say whether it carries this name." ;;
esac
[ -z "$ml_dsa_fingerprint" ] || echo "ml-dsa cert: $ml_dsa_fingerprint"
if [ "$conf_fec" = true ]; then
    echo "fec:         on, for a bauta that holds the obfuscation key and sets fec = true (docs/configuration.md, Forward error correction)"
    echo "             The server sends repairs only for the bursts that open within its ceiling: a bucket per connection, no deeper than 16 MB and refilled at no more than 4 MB/s, that every datagram of the protected flow drains, and that a burst's repairs drain by the bytes they take beyond the burst's own datagrams."
fi
if [ "$conf_session_auth" = true ]; then
    echo "session_auth: on, for a bauta client (authenticate once per QUIC connection)"
fi
echo
echo "Surge policy line (replace the address if this host is behind a relay):"
echo
# The credentials as the Surge policy line and the sing-box outbound below show
# them, the same two values for both. The password is printed only to a
# terminal. Without one, stdout is the journal of the timer's service or a log
# file, which other users can read. A credential read back out of a config
# edited by hand can hold a backslash, which there starts a TOML escape this
# script does not decode. The text between the quotes is then not the
# credential, so both forms print a pointer to the config instead.
shown_username="$conf_username"
if [ -t 1 ]; then
    shown_password="$conf_password"
else
    shown_password="<as in $CONF>"
fi
[[ "$shown_username" != *\\* ]] || shown_username="<as in $CONF>"
[[ "$shown_password" != *\\* ]] || shown_password="<as in $CONF>"
echo "  volto = masque, $address, $PORT, sni=$SNI, server-cert-fingerprint-sha256=${fingerprint#*=}, ${ech_part}username=$shown_username, password=$shown_password"
echo

# The same server as a sing-box `http` outbound. `version` 3 is HTTP/3, with
# CONNECT for TCP and CONNECT-UDP for UDP, which sing-box has from 1.15.0 on.
# volto serves no TCP, so a fallback to HTTP/2 or HTTP/1.1 could only fail, and
# it is turned off. sing-box takes the certificate pin as the base64 of the same
# SHA-256 the fingerprint above shows in hex, and with a pin it checks nothing
# else about the certificate.
#
# Every value goes through json_string. check_username and check_password
# refuse every character a JSON string would need escaped, so for a credential
# this run accepted the escape changes nothing.
fingerprint_b64="<unknown>"
fingerprint_hex="${fingerprint#*=}"
if [[ "$fingerprint_hex" =~ ^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$ ]]; then
    # printf's %b turns each \xHH into its byte, inside this shell.
    pin="$(printf '%b' "\\x${fingerprint_hex//:/\\x}" | openssl enc -base64 -A || true)"
    [[ ! "$pin" =~ ^[A-Za-z0-9+/]{43}=$ ]] || fingerprint_b64="$pin"
fi
echo "sing-box outbound, for sing-box 1.15.0 or newer (replace the address if this host is behind a relay):"
echo
echo "  {"
echo "    \"type\": \"http\","
echo "    \"tag\": \"volto\","
echo "    \"server\": $(json_string "$address"),"
echo "    \"server_port\": $PORT,"
echo "    \"version\": 3,"
echo "    \"disable_version_fallback\": true,"
echo "    \"username\": $(json_string "$shown_username"),"
echo "    \"password\": $(json_string "$shown_password"),"
echo "    \"tls\": {"
echo "      \"enabled\": true,"
echo "      \"server_name\": $(json_string "$SNI"),"
if [ -n "$conf_ech_key" ]; then
    echo "      \"certificate_sha256\": [$(json_string "$fingerprint_b64")],"
    echo "      \"ech\": {"
    echo "        \"enabled\": true,"
    echo "        \"config\": [\"-----BEGIN ECH CONFIGS-----\", $(json_string "$ech_list"), \"-----END ECH CONFIGS-----\"]"
    echo "      }"
else
    echo "      \"certificate_sha256\": [$(json_string "$fingerprint_b64")]"
fi
echo "    }"
echo "  }"
echo

# bauta is the one client that uses the obfuscation key, so its configuration
# file is printed when the config holds one. Each value is one the policy line
# above shows, under the name bauta's file gives it (docs/bauta.md). None needs
# a TOML escape: the credentials hold no quote or backslash, and every other
# value is a host name, hex, base64 or a pointer. bauta takes exactly one of
# the two pins, so the ML-DSA one is a comment to swap in.
if [ -n "$conf_obfuscation_key" ]; then
    shown_obfuscation_key="<as in $CONF>"
    if [ -t 1 ] && [[ "$conf_obfuscation_key" =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
        shown_obfuscation_key="$conf_obfuscation_key"
    fi
    case "$address" in
        *:*) bauta_address="[$address]:$PORT" ;;
        *) bauta_address="$address:$PORT" ;;
    esac
    echo "bauta configuration file (save it with mode 0600; replace the address if this host is behind a relay):"
    echo
    echo "  [server]"
    echo "  address = \"$bauta_address\""
    echo "  sni = \"$SNI\""
    echo "  certificate_sha256 = \"$fingerprint_hex\""
    [ -z "$ml_dsa_fingerprint" ] ||
        echo "  # ml_dsa_certificate_sha256 = \"${ml_dsa_fingerprint#*=}\""
    [ -z "$conf_ech_key" ] || echo "  ech_config = \"$ech_list\""
    echo "  obfuscation_key = \"$shown_obfuscation_key\""
    # bauta's repair ceiling keys are left out, so it takes their defaults.
    [ "$conf_fec" != true ] || echo "  fec = true"
    echo
    echo "  [auth]"
    echo "  username = \"$shown_username\""
    echo "  password = \"$shown_password\""
    echo
    echo "  [socks5]"
    echo "  listen = \"127.0.0.1:1080\""
    echo
    if [ -n "$ml_dsa_fingerprint" ]; then
        echo "certificate_sha256 pins the classical certificate and is the default. On a path"
        echo "with little loss, ml_dsa_certificate_sha256 can take its place: the server's"
        echo "ML-DSA flight is about twelve datagrams, and each one lost delays the handshake."
        echo "Set one of the two, not both."
        echo
    fi
fi

echo "Security notes:"
echo "  * The fingerprint above IS the trust anchor. Carry it to your device over a"
echo "    channel you trust and type it in yourself. Never use skip-cert-verify instead."
echo "  * $KEY must never leave this machine. There is no revocation: if it leaks,"
echo "    regenerate with --force and update the fingerprint on every client."
if [ -n "$conf_ech_key" ]; then
    echo "  * Keep the ech-config value as private as the password. The server never"
    echo "    publishes it, and with [security] require_ech = true it answers only a"
    echo "    client that holds it."
fi
if [ -n "$conf_obfuscation_key" ]; then
    echo "  * Keep the obfuscation key as private as the password, and give each server"
    echo "    a key of its own."
fi
echo

# After the report, so the fingerprint and the policy line are printed even when
# the service did not come up. A port already bound is the common cause, and it
# leaves the host without a proxy while the install would otherwise report
# success.
[ "$status" = active ] ||
    die "$SERVICE_NAME is $status after the install; the proxy is not serving -- see: journalctl -u $SERVICE_NAME -e"
