# Deployment

Target platform is a Linux host with systemd; the development host is macOS and
the test suite is expected to pass on both.

A stock Ubuntu 24.04 image already carries everything the release path needs:
`curl`, `tar`, `sha256sum`, `ssh-keygen`, `openssl` and systemd itself. `ufw` is not among
them and neither script requires it — the installer notices its absence and says
so instead of failing. Building on the host instead of downloading a release is
what adds requirements, and they are named under [building](#building).

## Building

Rust 1.100 or newer. `Cargo.lock` is committed, so build with the lockfile to
get the dependency graph the releases are built from:

```sh
cargo build --release --locked      # target/release/volto
```

On Debian or Ubuntu that needs `build-essential`, `pkg-config`, `cmake` and
`libclang-dev`. Compiling on the server itself is the simplest route. The
dependency stack is pure Rust apart from AWS-LC, the C and C++ library behind
the server's TLS (and, on musl, mimalloc). AWS-LC is the only TLS implementation
in the binary; `cargo test` also compiles rustls, the TLS of the test clients.
The static musl binaries are built
with [`cross`](https://github.com/cross-rs/cross), whose images carry a musl C
and C++ toolchain, cmake and libclang:

```sh
cross build --release --locked --target x86_64-unknown-linux-musl
```

A plain `cargo build --target x86_64-unknown-linux-musl` with Debian's
`musl-tools` does not work: AWS-LC's libssl is C++, `musl-tools` has no musl
C++ compiler, and bindgen, which generates the bindings at build time through
libclang, finds no C headers for a musl target there. Go is not needed.

A musl build also compiles mimalloc with the same C compiler and uses it as the global allocator in place of musl's `malloc`. Every other target keeps the platform allocator. The comment above the `mimalloc` dependency in `Cargo.toml` says why.

The release workflow builds both
targets with [`cross`](https://github.com/cross-rs/cross); the resulting static
binaries are attached to each tagged release together with a `SHA256SUMS` file
and `SHA256SUMS.sig`, the release key's signature over it.
Each archive unpacks to the binary, `LICENSE`, `README.md`, `script/` and
`docs/` -- so the installer runs straight out of it, and the pages both scripts
name when they refuse to install are on the host rather than only on the web.

## Certificates

Two paths. Pick one.

### ACME with DNS-01

The right choice when you own a domain and want clients to need no extra
configuration. When the domain's A record points at a UDP relay rather than at
the server, HTTP-01 and TLS-ALPN-01 cannot validate — they are answered at the
address the record names — so DNS-01 is the only usable challenge:

```sh
sudo apt install -y certbot python3-certbot-dns-cloudflare   # or your provider's plugin
sudo certbot certonly \
  --dns-cloudflare --dns-cloudflare-credentials /root/.secrets/cloudflare.ini \
  --key-type ecdsa \
  -d example.com
```

`--key-type ecdsa` is not only a performance preference. Until a client's address
is validated, QUIC lets a server send at most three times the bytes it received
(RFC 9000 §8.1, roughly a 3600-byte budget). An RSA chain can exceed that and
cost the handshake an extra round trip; an ECDSA chain fits comfortably.

The symlinks under `/etc/letsencrypt/live/` are readable by root only, so rather
than pointing volto at them, have the renewal hook copy the files into
`/etc/volto` and reload:

```sh
sudo tee /etc/letsencrypt/renewal-hooks/deploy/volto.sh >/dev/null <<'EOF'
#!/bin/sh
set -e
install -o root -g volto -m 0644 /etc/letsencrypt/live/example.com/fullchain.pem /etc/volto/fullchain.pem
install -o root -g volto -m 0640 /etc/letsencrypt/live/example.com/privkey.pem   /etc/volto/privkey.pem
systemctl reload volto
EOF
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/volto.sh
sudo /etc/letsencrypt/renewal-hooks/deploy/volto.sh   # run it once by hand
```

### Self-signed with fingerprint pinning

The right choice for a handful of your own devices when maintaining a domain and
DNS-01 credentials is not worth it. The client verifies one specific certificate
by its SHA-256 fingerprint instead of a chain.

Start from a release tarball; nothing has to be built on the host. The archives
are named `volto-<version>-<target>.tar.gz` for the two published targets,
`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` — which is what
`uname -m` already answers on a Linux host:

```sh
version=1.8.10                 # whatever the releases page shows
name="volto-${version}-$(uname -m)-unknown-linux-musl"
base="https://github.com/vcarus/volto/releases/download/v${version}"

curl -fsSLO "$base/$name.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
curl -fsSLO "$base/SHA256SUMS.sig"
curl -fsSLO https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh
bash deploy.sh --verify-signature SHA256SUMS SHA256SUMS.sig
sha256sum --ignore-missing -c SHA256SUMS

tar xzf "$name.tar.gz"
cd "$name"
sudo script/install-selfsigned.sh --binary ./volto
```

`--verify-signature` checks that `SHA256SUMS.sig` is the release key's
signature over `SHA256SUMS` and does nothing else; it needs `ssh-keygen` and
neither root nor the network. Releases before 1.4.0 carry no `SHA256SUMS.sig`,
so for them only the checksum line applies. The copy of `deploy.sh` fetched
here comes from the repository, so this check trusts the repository for the
key; a host that already runs volto has the key in its installed script. The checksum then ties the archive to that signed
list. See [the release signature](#the-release-signature) for what the key is.

`--ignore-missing` is what lets that check pass at all: `SHA256SUMS` lists the
archive for both architectures and you downloaded one, so without it the other
is reported as `FAILED open or read` and `sha256sum` exits 1. It still fails, as
it should, when the archive it can read does not match.

From a checkout instead; `--binary` is unnecessary there, because its default is
exactly what the build produces:

```sh
cargo build --release --locked
sudo script/install-selfsigned.sh
```

The installer creates the `volto` system user, installs the binary, generates an
EC P-256 certificate valid for ten years, derives `/etc/volto/config.toml` from
the shipped example with a random password, installs and starts the systemd unit,
opens the port in ufw if it is active, and prints the fingerprint, the expiry
date, a pasteable Surge policy line and the same server as a
[sing-box](#sing-box) outbound. It asks for the certificate name when
neither `--sni` nor `$SNI` is set and a terminal is attached, and refuses a name
that is not a host name (letters, digits, hyphens and dots, not ending in a
number); everything else has a default:

```sh
sudo script/install-selfsigned.sh \
  --sni volto.internal \
  --port 443 \
  --username yourname \
  --password 'or let it generate one'
```

The binary it installs is `./target/release/volto` unless `-b, --binary PATH`
names another; that is how `deploy.sh` points a first install at the binary it
unpacked from a release tarball rather than at a local build. Each option that
takes a value can come from the environment instead — `BINARY`, `SNI`, `PORT`,
`USERNAME`, `PASSWORD` — and `--help` lists the full set.

A username may not contain a colon (RFC 7617) and may not be longer than 32
bytes (see [configuration.md](configuration.md#auth)), and neither a username
nor a password may contain `"`, `\` or a control character, which would need
escaping in the generated TOML string and in the printed policy line. Neither
may contain a comma or whitespace, because the Surge policy line carries the
pair as `username=..., password=...`. The installer refuses them up front
rather than installing something other than what was asked for. Everything
else printable is accepted, `*`, `.`, `|` and `&` included, and a generated
password never runs into this.

A password given with `--password` is on the installer's command line, which
every local user can read in `/proc/<pid>/cmdline` while the run lasts, and
`sudo` records that command line in its log (`/var/log/auth.log` and the
journal), where it stays for as long as the log is kept. Leave
it out to have one generated, or set it in the environment of a root shell
(`sudo -i`, then `read -rs PASSWORD && export PASSWORD`), which no other user
can read. The installer writes the config with shell builtins and never hands
the password to another program as an argument, and `deploy.sh` passes it to
the installer in the environment.

Before the generated `config.toml` is installed, the binary being installed is
asked whether it can load it — the same `volto --check-config` question
`deploy.sh` puts to a release on the update path. A no ends the run with the
binary's own message and nothing written, so the cause can be fixed and the
installer re-run on a host it left untouched. A binary too old to know the flag
is not asked, and the install goes ahead as it always did.

`/etc/volto` belongs to root and the service reads it through its group:
the directory is `root:volto` 0750, the config and the key `root:volto` 0640,
the certificate `root:volto` 0644. The service user can change nothing in it.
Releases before this layout gave the directory and its files to the `volto`
user; `deploy.sh` moves such a host to the new layout, and leaves a symbolic
link or a file with a second name where it is and names it. The move is made by
a `deploy.sh` that knows the layout, which on an updated host is the copy the
first update installs at its end: the first update itself runs the old copy, so
the move lands on the next run after it, the timer's no-op run included, about a
day later. A host whose update was refused or rolled back keeps the old copy and
the old layout, which still works.

Re-running is safe: on a host that already has `/etc/volto/config.toml`, the
config file, the certificate, the user, the binary and the unit are kept, and the
service is not restarted; only a missing binary or unit is installed.
`--force` regenerates the certificate only — it never rewrites `config.toml`, so
hand edits survive — and reloads the running service so it serves the new one.
Regenerating changes the fingerprint, and every client then has to be updated.
`--replace-binary` is the one way the installer replaces an installed binary: it
asks the new binary whether it can load the existing config, keeps the current
binary and unit as `.prev`, restarts the service and puts both back if it does
not stay up, the way `deploy.sh` does. On a host the timer keeps updated,
`deploy.sh --tag` is the usual way to change the binary.

Generating the certificate by hand instead:

```sh
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout /etc/volto/key.pem -out /etc/volto/cert.pem \
  -days 3650 -nodes \
  -subj "/CN=volto.internal" \
  -addext "subjectAltName=DNS:volto.internal" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth"

sudo chown root:volto /etc/volto/cert.pem /etc/volto/key.pem
sudo chmod 0644 /etc/volto/cert.pem
sudo chmod 0640 /etc/volto/key.pem

openssl x509 -in /etc/volto/cert.pem -noout -fingerprint -sha256   # for the client
openssl x509 -in /etc/volto/cert.pem -noout -enddate               # note the expiry
```

The SAN is what gets matched — a bare CN has not been accepted for years — so it
must be present even though the name is fictional. The name need not resolve:
the client connects to an address and uses this only as the SNI and the name to
match.

What pinning changes, and why each point matters:

- **The fingerprint is the trust anchor.** Generate it on the server, and carry
  it to each client yourself. If it arrives over a channel someone else can
  rewrite, pinning buys nothing — an attacker supplies their own fingerprint.
- **The private key never leaves the machine.** Not into backups, not into chat.
- **There is no revocation.** If the key may have leaked, the only remedy is
  regenerating (`--force`) and updating the fingerprint on every client by hand.
- **Track the expiry date yourself.** A pinning client usually skips validity and
  hostname checks, so an expired certificate may fail silently and only surface
  after a client update. The installer prints the date; put it in a calendar.
- **Never use `skip-cert-verify` instead of pinning.** It disables server
  identity entirely, and Basic credentials are sent on *every* request — a man in
  the middle collects the username and password on first use.

## Deploying from releases

[`script/deploy.sh`](https://github.com/vcarus/volto/blob/main/script/deploy.sh) turns the release page into the
deployment mechanism: it resolves the newest release (or the one given with
`--tag`), downloads the tarball for the host's architecture, verifies the
release's signature and the tarball's checksum (see
[the release signature](#the-release-signature)), and then does whichever of
three things the host needs:

- **No install yet** (`/etc/volto/config.toml` absent): it runs the bundled
  `install-selfsigned.sh` for the full first-time setup, so the same flags and
  environment variables apply (`--sni`, `--port`, `--username`, `--password`,
  and `--ech-public-name` for [Encrypted Client Hello](#encrypted-client-hello)
  in the same run).
- **Older version installed**: it asks the release it is about to install
  whether it can load this host's `/etc/volto/config.toml` and stops if it
  cannot (see [before the swap](#before-the-swap)); otherwise it keeps the
  current binary at `/usr/local/bin/volto.prev` and the current unit at
  `/etc/systemd/system/volto.service.prev`, swaps in the new one, refreshes the
  systemd unit and restarts. If the restart fails, which under `Type=notify`
  includes a server that never reports ready, or if the service is not running
  a few seconds later, both are restored, systemd is reloaded, the service is
  restarted, and the script fails loudly. A signal in that window (a Ctrl-C, an
  SSH session that drops, a stop of the timer's service) restores both as well,
  and the run fails. The unit is covered because it is
  refreshed on every update and carries the hardening directives an older host
  is most likely to reject.
- **Already on that version**, with the config and the unit in place: it exits
  without touching anything. The presence checks are part of the deal —
  deleting `/etc/volto/config.toml` and re-running is the supported way to
  regenerate it (the certificate and the system user survive, so the
  fingerprint does not change). That re-run has to be made from a terminal or
  with `PASSWORD` set: the new config gets a new password, and a run without a
  terminal, such as the timer's, refuses to generate one on a host that
  already has an install, since nobody would see it. What decides this is the version string and
  nothing else, so a binary that reports the wanted version is left in place
  whatever its bytes are; `--force` below is how it gets replaced.

`--dry-run` prints which of the three a run would pick and stops before doing
anything about it. It needs an explicit `--tag`, since resolving "latest" is a
network call, and it is how `tests/it_deploy.rs` exercises the decision without
root, systemd or a download.

`--force` takes the download, verify, install and restart path even when the
installed version already matches and the config and unit are both in place. It
needs `--tag` for the same reason `--dry-run` does: a reinstall is about the
bytes of one named release. Nothing else about the path changes, the rollback
guard included, and neither `/etc/volto/config.toml` nor the certificate is
rewritten. A dry run reports the same decision as `dry-run: would reinstall
v0.4.7`. The case it is for is a release deleted and published again under the
same tag: the convergence check compares version strings, so a host that already
reports that version keeps the bytes of the first upload until a run is forced.

### The release signature

Every release from 1.4.0 on carries `SHA256SUMS.sig`, a signature over
`SHA256SUMS` made with the release key. `deploy.sh` carries the public half of that key in its
`RELEASE_SIGNER` line and verifies the signature with `ssh-keygen -Y verify`
before it reads a checksum. The private half is not stored on GitHub. The
release workflow builds the tarballs, attests their provenance and leaves a
draft; the maintainer verifies the attestation, signs and publishes. Control of
the repository or of the release page is therefore not enough to produce a
release that a host installs.

A release whose signature is missing or wrong is refused, and the running
service is left alone. The daily timer has no way around that. The script reads
`SHA256SUMS` itself and does not hand it to `sha256sum --check`: every line must
be exactly a digest, two spaces and an archive name, and exactly one line must
name the archive being installed.

Releases before 1.4.0 have no `SHA256SUMS.sig`. `--allow-unsigned` installs one
of them, and needs `--tag`, so it applies to one named release:

```sh
sudo volto-deploy --tag v1.3.7 --allow-unsigned
```

With the flag nothing but the release page vouches for that release: the
checksum list comes from the same page as the archive. The flag is refused for
1.4.0 and every later release, so removing a signature
from the release page does not make a signed release installable. A signature
that is present and does not verify is refused with or without the flag. After
such an install the copy at `/usr/local/sbin/volto-deploy` is left as it was:
the script a release from before signing carries verifies nothing, and
installing it would end the check for every later release. For the same reason
`--enable-timer` is refused when there is no copy to install, which is the case
for a piped run that installs an unsigned release.

What the signature does not cover is the first run. The one-line bootstrap
pipes `deploy.sh` from the repository, so on a bare host the key is whatever
that copy says, and the timer units it writes come from its own text. From then on the installed copy at
`/usr/local/sbin/volto-deploy` is owned by root. A run replaces it from a
release whose signature it has verified, which is also how a new key would
reach a host, or from the file the run itself was started from; a piped run has
no such file and replaces nothing.

The script is also its own bootstrap. On a bare host, pipe it straight from the
repository and let it do the downloading — everything it installs comes out of
the release tarball, after its signature and checksum have been verified. With
stdin being a pipe it never prompts, so give `--sni` (and friends) explicitly or
accept their defaults:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh |
  sudo bash -s -- --enable-timer --sni volto.internal --port 443 \
       --username yourname --password 'or let it generate one'
```

Omitting `--password` is also fine, and usually better: the installer generates
18 random bytes — 144 bits, 24 characters — and prints the result in the final
Surge policy line and sing-box outbound when its output is a terminal, and no
command line ever carries it. Without a terminal (a log file, the journal) both
name `/etc/volto/config.toml` in place of the password. A `--password` on this
command line is readable by every local user while the run lasts and stays in `sudo`'s log. `--username` is independent, so naming the user still leaves
the password generated.

The no-op path is what makes it safe to run on a schedule:

```sh
sudo script/deploy.sh --enable-timer
```

installs the script as `/usr/local/sbin/volto-deploy` plus a systemd timer that
re-runs it daily (`OnCalendar=daily`, randomized by up to an hour, `Persistent=`
so a powered-off day is caught up). Every later deploy refreshes the installed
copy of the script from the release it just verified, so the timer keeps pace
with the repository. `journalctl -u volto-deploy.service` shows what each run
did; a failed update leaves `volto-deploy.service` in a failed state while the
timer stays active, which is the signal to go look. Every run except a dry run
and `--verify-signature` holds a lock on `/run/volto-deploy.lock` (with `flock`,
or a directory beside it where `flock` is missing), so a run started by hand
while the timer's run is going fails at once and changes nothing.

### Before the swap

On every update, and on a rollback above all, the script asks the binary it is
about to install whether it can load the configuration this host already has:

```sh
volto --check-config --config /etc/volto/config.toml
```

The check runs with the `RUST_LOG` the service unit sets, or without one when
the unit sets none (the [systemd](#systemd) section says which values are
refused). If the answer is no, nothing is installed, the running service is not
touched, and the run fails with the candidate's own message — file, line and
column — on stderr. Asking before the swap is the only time the answer is worth
having: afterwards the service is already down, and the guard below has restored
the release you were trying to leave.

Whether the candidate can be asked at all is decided by looking for the flag in
its own `--help`, not by running it and reading how it fails, so a release from
before the flag existed is never mistaken for a bad configuration. Such a
release simply goes unchecked — which means a rollback *past* the release that
introduced `--check-config` is exactly as unguarded as it always was, and gets
the advisory below instead.

### Rolling back

Rolling back is the same flow pinned to an older release:

```sh
sudo volto-deploy --tag v1.4.0
```

A release before 1.4.0 is not signed and needs `--allow-unsigned` beside
`--tag` (see [the release signature](#the-release-signature)).

Add `--force` when the host already reports the version being pinned to. The
convergence check compares version strings, so without it that run is a no-op
and the binary on the host stays where it is.

It is also the one flow nobody rehearses, so the script states the two things
that go wrong on the way back before it does anything about them.

**The config file goes back with nothing.** The script never rewrites
`/etc/volto/config.toml` or the certificate — both belong to
`install-selfsigned.sh`'s first run and to you afterwards — and an older volto
refuses a key added after it, refusing the *whole* file rather than the key,
so the service does not start at all. Before pinning, comment out every key
introduced after the target release; for anything older than v0.4.5 that
includes `mtu_upper_bound`, which every install carries. On a rollback the
check above catches this first, when the target release is new enough to be
asked. [Version compatibility](configuration.md#version-compatibility) says
which key arrived when, why every install carries `mtu_upper_bound`, and what
the startup error looks like and how to act on it.

The script's own guardrail does not help here, and reads backwards if you are
not expecting it: when the newly installed binary is not running a few seconds
later, the previous binary and the previous unit are both restored, which on a
rollback is the release you were trying to leave.

**The unit goes back with the binary.** A release from before `Type=notify`
never reports ready, and under the current unit its start fails after
`TimeoutStartSec=`. `volto-deploy` installs the unit of the release it installs,
so a rollback through it is safe. A rollback by hand has to restore
`/etc/systemd/system/volto.service.prev` together with `/usr/local/bin/volto.prev`
and run `systemctl daemon-reload` before the restart:

```sh
sudo install -m 0755 /usr/local/bin/volto.prev /usr/local/bin/volto
sudo install -m 0644 /etc/systemd/system/volto.service.prev /etc/systemd/system/volto.service
sudo systemctl daemon-reload
sudo systemctl restart volto
```

**`--tag` is not a pin.** The script carries no version pin of its own; a run
without `--tag` moves the host forward to the newest *published* release. So a
rollback left alone is undone by the next timer tick, within a day. Hold it
with

```sh
sudo systemctl disable --now volto-deploy.timer
```

**A run without `--tag` never goes back.** When the release marked latest is
older than the installed one, the run refuses and fails, and the timer's unit
shows it. "Latest" is a mark on the release page that can be moved to any older
release, and an older release still carries a valid signature, so without the
refusal a host could be walked back to a release with a known defect. Deleting a
bad release from the releases page therefore rolls no host back: it stops hosts
that have not yet taken it from taking it, and each host that has is rolled back
by hand with `--tag`.

## systemd

The shipped unit is [`script/masque.service`](https://github.com/vcarus/volto/blob/main/script/masque.service). Manual
installation:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin volto
sudo install -m 0755 target/release/volto /usr/local/bin/volto
sudo install -d -o root -g volto -m 0750 /etc/volto
sudo install -o root -g volto -m 0640 script/config.example.toml /etc/volto/config.toml
sudo install -m 0644 script/masque.service /etc/systemd/system/volto.service
sudo systemctl daemon-reload
sudo systemctl enable volto
```

`enable` without `--now` on purpose: the service is not started yet. Then edit
`/etc/volto/config.toml`: set the `cert`/`key` paths and **set `[auth].users`**.
An empty user list means no authentication at all, and the password the example
ships is a placeholder published in this repository and in every release
tarball, so a server started before this edit accepts a credential anybody can
read. The server warns about both at startup and refuses neither, so the order
of these two steps is what keeps the port shut until the file is right.

The file holds the passwords in clear text. The server warns at startup, on
every reload and in `--check-config` when the file is readable by every user on
the host (a mode with the `o+r` bit, such as 0644 from a copy made under umask
022); `chmod o-r /etc/volto/config.toml` clears it. The group-readable 0640
installed above draws no warning.

Start it once that edit is made:

```sh
sudo systemctl start volto
```

The unit runs as a fixed system user rather than with `DynamicUser=yes`: the
files in `/etc/volto` are granted to its group (`root:volto`, key mode 0640), and
a reload reads them again from the paths the config names. A dynamic user has no
stable group to grant them to; each file would have to be passed with
`LoadCredential=` instead. `AmbientCapabilities=CAP_NET_BIND_SERVICE` is what
allows binding a low port without root, and the rest of the unit is standard
systemd hardening — `ProtectSystem=strict` with no writable path, `UMask=0077`,
`ProcSubset=pid`, a `@system-service` syscall filter without `@resources`, no
new privileges.

The unit is `Type=notify`. volto sends `READY=1` to the socket systemd names in
`NOTIFY_SOCKET` once its UDP listener is bound, and systemd counts the start as
done from that message on. So when `systemctl start` or `restart` returns 0, the
port is bound and the accept loop is about to run. A binary that cannot be
executed still fails the start at once, and so does a server that exits during
startup. A start that has sent nothing after `TimeoutStartSec=15` fails, and
systemd stops the process: startup reads a few files and binds one socket, so a
start that takes that long will not finish. Outside systemd, with no
`NOTIFY_SOCKET`, nothing is sent and nothing is logged. When the variable is set
and the socket cannot be used, the server logs one warning (`log_id=wkj009dk`,
`log_id=h6ro04gv` or `log_id=kyd7134y`) and serves without notifications.

Rolling back to a release from before `Type=notify` needs its unit too; see [rolling back](#rolling-back).

The QUIC endpoint can stop while no shutdown was asked for: quinn ends it when
the socket's receive call fails with an error other than a connection reset.
Nothing can be served after that, so the server logs `log_id=9lq1eh39` at
`err` and exits with status 1, and `Restart=on-failure` starts it again after
`RestartSec=`.

To change what the server writes while it runs, change `[log] level` in the
configuration file and reload: `systemctl reload volto` replaces the filter and
closes no connection, and the same reload with the old value turns it back.

`RUST_LOG` overrides the configured log level without editing the config:

```ini
# /etc/systemd/system/volto.service.d/debug.conf
[Service]
Environment=RUST_LOG=volto=debug,quinn=info
```

A `RUST_LOG` the unit sets is read once, at startup, and wins over `log.level`
for the life of the process. A reload then leaves the filter alone, and a
changed `log.level` draws a warning saying that `RUST_LOG` overrides it. So a
level that is to be changed while the server runs belongs in the file, and
`RUST_LOG` only in a unit that is to keep one filter until the next restart.

`RUST_LOG` is held to the rule `log.level` is held to. A value that turns this
server's own lines off stops the start with an error filed at `err`, because the
configuration warnings, the open-proxy warning among them, are among those
lines. These values are refused:

- a bare `off` or `0`, in any letter case;
- `volto=off`, or `off` for a module of it, such as `volto::quic=off`;
- a directive list with no default level and no `volto` directive, such as
  `quinn=debug` or a lone `quinn=off`, which matches none of this server's
  lines.

Write `info,quinn=debug` to raise another crate and keep this server's lines,
or `info,quinn=off` to silence another crate. Spaces around the value and
around each directive are removed before the value is judged and applied.

The update check covers the unit's value. `volto-deploy` and
`install-selfsigned.sh --replace-binary` read the `RUST_LOG` the unit sets
(from `Environment=` and from the files `EnvironmentFile=` names) and run
`volto --check-config` with it, so a value the new release refuses stops the
update before the swap, with the old binary still running. A value that
systemd prints quoted, or that holds a quote or a backslash, is not read: the
check then runs without it and the run says so. `volto --check-config` itself
judges `RUST_LOG` whenever it is set in its environment.

A `RUST_LOG` value that does not parse is reported at startup, and `log.level`
is used instead. So are two kinds of value that the filter accepts. An empty
value enables no line at all. A single word that is not one of the five level
names is refused too: a typo such as `warning` is read as a target name and
enables no line either, a real target name alone, such as `volto`, is refused by
the same rule, and so is a bare digit such as `3`. Write a directive such as
`volto=trace` to raise one target.

From v1.8.9 on, `RUST_LOG=info,volto::tunnel=debug` adds a record of each
tunnel to the production lines. A TCP tunnel ends with `tcp tunnel closed`, which carries
`remote`, `stream_id`, `authority`, `to_target_bytes`, `to_client_bytes`,
`life_ms` and `ended`. A CONNECT-UDP session ends with `udp session closed`,
which carries `remote`, `stream_id`, `quarter_stream_id`, `to_target_packets`,
`to_target_bytes`, `to_client_packets`, `to_client_bytes`, `life_ms` and
`ended`. The counts are payload bytes and packets that the target socket, or
the QUIC connection towards the client, accepted. `remote` is the address on
the connection's `connection established` line. `ended` is `finished`,
`client_abort`, `target_error` or `cut`, and for a session also `idle_timeout`,
`unanswered_budget` or `malformed`. `cut` means the tunnel's task was ended
from outside while the tunnel was open, at the end of its connection or of the
process. A tunnel that is open when its connection ends reports `cut` or
`client_abort`, whichever its task met first.

The `tcp tunnel established` line, at `info`, carries `attempts` after
`connect_ms`: how many of the target's addresses the connect started, the one
that accepted included. A value above one means an earlier address failed or
had not answered within `CONNECT_ATTEMPT_DELAY` of its start. The `udp session
established` line has no such field.

Log lines carry a syslog priority when systemd is reading them, so journald's own
severity filter works rather than needing a text search. The reason a start
failed is filed at `err` the same way:

```sh
journalctl -u volto -p warning --since -24h
```

A runbook or an alert matches on a line's `log_id` rather than on its words. This selects the warning a connection that ended badly writes, and nothing else:

```sh
journalctl -u volto --since -24h | grep log_id=9pds6tk6
```

See [`[log]`](configuration.md#log) for the rest of the line format.

`volto --diagnostics --config /etc/volto/config.toml` prints a support bundle with the passwords redacted; see [collecting a support bundle](configuration.md#collecting-a-support-bundle).

### The watchdog

The unit sets `WatchdogSec=60`, and systemd passes it to volto as
`WATCHDOG_USEC`. volto sends `WATCHDOG=1` once right after `READY=1` and then
every half of that, 30 s. When 60 s pass without one, systemd counts the
service as failed, sends it `SIGABRT`, and `Restart=on-failure` starts it again
after `RestartSec=`. So a server that has stopped is detected between 30 and
60 s after it stopped, and every connection it still held is cut.

The keep-alive is sent from the same future as the accept loop, on the thread
that runs it, and its timer is turned by the runtime's worker threads. It
therefore stops when the accept loop's thread is stuck, and when every worker
is stuck. What it does not cover, on purpose: a blocking pool whose every thread
waits on a name lookup, and one connection whose own tasks wait on each other.
Both are partial failures that leave the other connections working, and a
restart would cut all of them.

Why 60 s: RFC 9000, section 10.1, closes a connection silently once it has been
idle for longer than the smaller of the two endpoints' `max_idle_timeout`
values, raised to three probe timeouts when those are longer. Surge advertises
30 s. A server that stopped is detected no sooner than 30 s after its last
packet. By then such a client has discarded its connections, unless three of
its probe timeouts add up to more than 30 s, so the restart ends nothing that
was still usable. A shorter value would cut connections that
a brief stall of the host would have left alive.

A watchdog timeout shows in the journal as systemd's own lines for the unit, a
`Watchdog timeout` line and then the kill with `SIGABRT`:

```sh
journalctl -u volto --since -24h | grep -i watchdog
```

`SIGABRT` asks the kernel for a core dump. Whether a core file is written, and
where, is the host's core-dump setting (`systemd-coredump`, `apport` or
`kernel.core_pattern`), not the unit's. To change the interval, or to switch the
watchdog off, use a drop-in, then `systemctl daemon-reload` and
`systemctl restart volto`:

```ini
# /etc/systemd/system/volto.service.d/watchdog.conf
[Service]
# 0 switches the watchdog off; volto then sends no keep-alive.
WatchdogSec=0
```

## Firewall

QUIC is UDP. This is the single most common reason for "it works locally but the
client cannot connect":

```sh
sudo ufw allow 443/udp       # only if ufw is installed and active
sudo ss -lunp | grep 443     # confirm volto is actually listening on UDP
```

A stock Ubuntu image has no `ufw`, so that first line is a `command not found`
rather than a missing rule — the installer says as much in its own words, "no
active ufw detected — open UDP 443 yourself if a firewall is in the way". Open
the port wherever this host actually filters, if it filters at all.

A cloud provider's security group needs the same rule, on UDP.

## File-descriptor budget

Each tunnel, TCP or UDP, costs one descriptor, and one client multiplexes many
onto a single QUIC connection. The quota is per connection, so
`max_targets_per_conn` and systemd's `LimitNOFILE` are two halves of one budget:
the number the process has to have descriptors for is the **product**, plus
`FD_HEADROOM` = 64 descriptors for the listening socket, stdio and the
certificate a `SIGHUP` re-reads. A TCP tunnel that is still connecting may have
more than one attempt in flight to the target's addresses; each attempt beyond
the first holds a slot of the same quota, and none is started when the quota
has no slot free, so the product still bounds the descriptors. With
`max_connections = 0`, which removes the
connection cap, the check counts one connection's quota. A QUIC stream holds no
descriptor of its own. Not counted are the resolver sockets of lookups whose
request has already given up: such a lookup keeps its socket to the nameserver
open until `getaddrinfo` returns, and the lookup budget allows up to 384 of them
at the defaults, so the process can need that many more:

```
limits.max_connections × limits.max_targets_per_conn + 64
```

The shipped defaults make that 256 × 256 + 64 = 65600, and the shipped unit sets
`LimitNOFILE=131072`, so a stock install has room over. The drop-in below is for
operators who raise either limit past that point: at `max_connections = 512` the
number needed is 512 × 256 + 64 = 131136, past what the unit grants, and clients
at their quotas can then consume every descriptor the process has, leaving none
for the listening socket, for the certificate a `SIGHUP` re-reads, or for
anything else. Fd exhaustion is not a crash here — a tunnel whose `socket()`
fails is refused with a 500 and `Proxy-Status: volto; error=proxy_internal_error`,
one request at a time, and the tunnels already running are untouched — but it is
a degradation that hits every connection at once. That error type is what
distinguishes it from an unreachable destination: it is RFC 9209's "internal
error unrelated to the origin", so a burst of them in a client's logs points at
this host's descriptor budget rather than at the targets, and it carries no
`next-hop` because nothing was contacted. The same answer covers the other ways
a host can run out — no kernel buffer, no ephemeral port left to bind.

volto compares that number against `RLIMIT_NOFILE` at startup and on every
reload, and warns when it does not fit, which is worth heeding rather than
silencing. Take the headroom in
whichever direction suits the host: raise `LimitNOFILE`, or lower
`limits.max_connections`, which is also the knob that bounds memory.

```ini
# /etc/systemd/system/volto.service.d/nofile.conf
[Service]
LimitNOFILE=262144
```

## UDP socket buffers

On a high-bandwidth path the kernel's UDP socket buffers are where packets are
dropped first, and two different sysctls decide how big they are. Only one of
them is a ceiling:

* `net.core.rmem_default` / `wmem_default` is what a socket gets when the
  application never asks — about 208 KiB on a stock Linux.
* `net.core.rmem_max` / `wmem_max` is the most an application may *request*.
  Raising it does nothing at all for a program that does not ask.

quinn never calls `setsockopt` itself, so volto asks.
`limits.socket_recv_buffer` and `limits.socket_send_buffer` are requested when
the socket is created, `DEFAULT_SOCKET_RECV_BUFFER` = 2 MiB and
`DEFAULT_SOCKET_SEND_BUFFER` = 2 MiB by default, so on this server the ceiling
is the sysctl that matters:

```sh
sudo sysctl -w net.core.rmem_max=4194304
sudo sysctl -w net.core.wmem_max=4194304
```

Sized so the default request fits with room to spare; put the same lines in
`/etc/sysctl.d/` to survive a reboot. On macOS the ceiling is
`kern.ipc.maxsockbuf`. A host either caps the request at its ceiling or fails it
outright. Either way volto warns at startup, names the sysctl to raise, and
comes up on the operating system's default, so a host that never had these
touched says so in its own log rather than dropping packets quietly.

Two readings that look wrong and are not. Linux reports a granted buffer as
double the size — the accounting includes per-packet overhead — so a satisfied
2 MiB request shows as `rb 4194304` in `ss -uanpm`, and that same number is what
the startup line prints as `so_rcvbuf`. And both keys take effect only when the
socket is created: a reload does not rebind it, so changing them needs a
restart. `0` hands the size back to the operating system.

## Reloading

`systemctl reload volto` sends SIGHUP. volto re-reads the configuration file and
applies it to connections accepted from then on: a renewed certificate, a new
or previous ECH key file, a changed user list, a raised or lowered `limits.max_connections`, changed transport
parameters. A changed `log.level` applies to the whole process at once, since
it decides only which lines are written. Established connections keep the
configuration they were accepted with — a tunnel's rules must not change
mid-transfer, and QUIC cannot renegotiate transport parameters anyway.

A SIGHUP that arrives while volto is still starting is taken as a reload once
the listener is bound. Only in the first milliseconds of the process, before the
handler exists, does the signal end it; the shipped unit sets
`RestartForceExitStatus=SIGHUP`, so systemd starts it again.

That matters when the change is meant to revoke access: a client that still holds
an established connection keeps working on the old credentials, and keep-alives
routinely hold one open across long idle periods. Use `systemctl restart volto`
rather than `reload` when the old credentials must stop working — a restart
closes those connections after the shutdown grace period (see
[Graceful shutdown](#graceful-shutdown)) instead of leaving them running.

Some keys are startup-only: `server.listen`, `limits.socket_recv_buffer` and
`limits.socket_send_buffer`. A reload accepts a new value for one of them and
applies the rest of the file, but the key itself needs a restart, and the
reload warns saying so. `log.level` is reloadable: a reload replaces the log
filter of the running process. `RUST_LOG`, when the unit sets it, overrides
`log.level` until the next restart, and a reload then warns that the changed
level did not apply.

A reload is all-or-nothing. Parsing, validation, certificate loading and ECH
key loading all happen before anything is swapped in, so there is no state where a new
certificate is paired with an old user list. If the file is broken, volto logs
the error and **keeps running on the previous configuration**; it never exits.
That property is the point: the process sending this signal is usually a renewal
hook running unattended, and a typo must not become an outage.

## Graceful shutdown

SIGTERM stops the endpoint from accepting new connections, sends GOAWAY on the
established ones and waits for their tunnels to finish, up to
`server.shutdown_grace` (default 5 s). The default is short on purpose: a
client that keeps using a connection after GOAWAY instead of opening a new one
— Surge does — has every new request fail until the drain ends, so a long
grace period trades a longer outage for every new request against finishing the
transfers already in flight. Raise it if long transfers matter more to you than
a few seconds of failed requests at each restart.

The tunnels get one grace period. After it, the endpoint gets
`CLOSE_FLUSH_TIMEOUT` = 1 s to flush its CLOSE, and then a name lookup still
running on the blocking pool gets `EXIT_SLACK` = 1 s more, because
`getaddrinfo` cannot be cancelled. Past that the process exits with the lookup
still running; nothing is left to read its answer. So the exit takes at most
`shutdown_grace + CLOSE_FLUSH_TIMEOUT + EXIT_SLACK`, which is
`shutdown_grace + 2` seconds at the shipped constants. Set systemd's
`TimeoutStopSec` above that bound, not above the grace period alone: the
shipped unit uses 45, which covers the 7 seconds the default grace of 5 can
take. An hour is the most that can be configured, because a drain
longer than that has outlived any service manager's patience and would only
replace the graceful ending with a SIGKILL. At that ceiling the bound is 3602
seconds, so `TimeoutStopSec` has to be raised past 45 as well, or systemd sends
SIGKILL mid-drain. `shutdown_grace = 0` closes every tunnel at once.

The GOAWAY carries an identifier, and it is a promise in both directions.
Requests below it were already accepted and are still served during the drain,
tunnel and all, even if the client only finishes sending them after the signal.
Requests at or past it are rejected with `H3_REQUEST_REJECTED`, which tells the
client they were not processed and may be retried on another connection.

Sending the GOAWAY is itself bounded by `limits.max_idle_timeout`, because a
peer decides when a write to it completes: one that grants no flow-control
window on the control stream would otherwise hold that connection's drain open
for the whole grace period, and with it the process. A connection whose peer will
not take the frame within that bound drains without one and is closed when its
tunnels end, exactly as it would have been otherwise.

A SIGHUP that arrives once the drain has begun is refused and logged: the
listener has been closed by then, and reopening it to accept handshakes that are
seconds from being closed again would be worse than doing nothing. Reload before
you stop, not during.

## Running behind a UDP relay

volto needs no special configuration to sit behind a plain layer-4 UDP
forwarder, because TLS terminates only at volto itself. The relay moves opaque
UDP packets and holds no key material. Three things are worth knowing:

- **Keep the relay's UDP conntrack timeout above the keep-alive interval.** On
  Linux `nf_conntrack_udp_timeout` defaults to 30 seconds. volto sends
  keep-alives every 20 seconds by default, which refreshes the mapping in time;
  if your relay expires entries faster, lower `keep_alive_interval` well under
  that value and lower `max_idle_timeout` with it (the keep-alive must stay
  below half the idle timeout, and volto refuses to start otherwise).
- **Issue certificates with DNS-01** when the domain's A record points at the
  relay — the other challenge types validate against that address and cannot
  reach volto; see [ACME with DNS-01](#acme-with-dns-01) above.
- **Point the client at the relay's address, and the certificate name at the
  domain.** In Surge that is `sni=` plus `server-cert-verify-name=`:

  ```
  volto = masque, 203.0.113.10, 443, sni=example.com, server-cert-verify-name=example.com, username=user1, password=…
  ```

  In sing-box, `server` is the relay's address and `tls.server_name` the
  domain; see [sing-box](#sing-box).

One consequence to plan for: every client then reaches volto from the relay's
address, so per-IP banning at the server cannot distinguish them — see
[fail2ban](#fail2ban) below.

A second one: the rule that refuses a tunnel to one of this host's own addresses
cannot see the relay's, because no interface here carries it, so a target that
names the relay is judged like any other public address. See
[`[security]`](configuration.md#security).

## Encrypted Client Hello

ECH is optional. Without a key the server runs plain TLS 1.3; with one, a client
that holds the server's ECHConfigList sends its real server name encrypted, and
only the key's public name travels in the clear.

**On a first install the installer does it in the same run.** Give
`--ech-public-name <name>` to `install-selfsigned.sh`, or to `deploy.sh`, which
passes it on:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh |
  sudo bash -s -- --enable-timer --username yourname --ech-public-name public.example
```

It generates `/etc/volto/ech.pem` with that public name, writes `ech_key` into
the new `config.toml`, and prints the Surge policy line with `ech-config` in
it and the sing-box outbound with an `ech` object. The list is printed only to
a terminal, as the password is; a run without
one prints the command that shows it. The option is in the installer from
v1.8.8 on, and an older installer refuses it as unknown. On a host
that already has a `config.toml` the option writes nothing and the run prints
the steps below, because that file is never rewritten. Once the config names an
ECH key, by either route, every run of the installer prints the policy line
and the outbound with the current key's list, which is also how to get them
again after a key rotation.

**By hand, on a host that is already installed.** Generate the key on the host,
so the private key never leaves it. `/etc/volto` belongs to root, so the key is
written as root and given to the service's group, as the other files there are.
`ech-keygen` run as root in that directory creates the file `root:volto` 0640
itself; the last two lines make sure of it with a release that does not:

```sh
sudo volto ech-keygen --public-name public.example --out /etc/volto/ech.pem
sudo chgrp volto /etc/volto/ech.pem
sudo chmod 0640 /etc/volto/ech.pem
```

It prints the ECHConfigList as one base64 line; `volto ech-config
/etc/volto/ech.pem` prints it again later. Point `server.ech_key` at the file
and reload. The reload line `configuration reloaded` then carries `ech=true`
with the key's `ech_config_id` and `ech_public_name`, and
`ech_previous_config_id=-`, because no previous key is configured. The startup
line `accepting QUIC connections` carries the same fields after a restart.

The public name is what an observer sees, so choose a name that says nothing
about this server. It does not go into `[security].expected_sni`, and the real
name stays there. What `ech-keygen` accepts as a public name, why it stays off
that list and what each ClientHello gets are under
[Encrypted Client Hello](configuration.md#encrypted-client-hello).

Keep the ECHConfigList as private as a password. The server never publishes it,
and that is what lets the gate treat it as a credential.

In Surge, the list goes into the policy's `ech-config`. `sni` then names the
real server and travels inside the encryption, while the public name is what
goes on the wire:

```
volto = masque, 203.0.113.10, 443, sni=example.com, server-cert-verify-name=example.com, ech-config=AEX+DQBB…, username=user1, password=…
```

In sing-box, the list goes into `tls.ech.config` as the lines of a PEM block,
shown under [sing-box](#sing-box).

### Rotating the ECH key

The server accepts a previous key beside the current one,
[`[server].ech_previous_key`](configuration.md#rotating-the-key), so a rotation
changes the server first and the clients after it, and no client is cut off
in between:

1. Generate the new key with `--replaces` naming the current key file. The
   server picks the key by the config_id a ClientHello names, so two keys with
   one config_id are refused, and `--replaces` gives the new key a config_id
   other than the current key's. It also gives it the current key's public
   name and `maximum_name_length`. Add `--public-name` only when the name is
   meant to change: the public name is sent in the clear, and with two names
   an observer sees both during the rotation. `--replaces` names the file
   `ech_key` points at now and `--out` a file that does not exist yet, so the
   second rotation needs other file names than this example; a date in the
   name keeps them apart.

   ```sh
   sudo volto ech-keygen --replaces /etc/volto/ech.pem --out /etc/volto/ech-new.pem
   sudo chgrp volto /etc/volto/ech-new.pem
   sudo chmod 0640 /etc/volto/ech-new.pem
   ```

2. In `[server]`, set `ech_key` to the new file and `ech_previous_key` to the
   old one, and run `systemctl reload volto`. Check that the journal says
   `configuration reloaded` with the new key's `ech_config_id` and the old
   key's `ech_previous_config_id`. A key the service cannot read, or a
   config_id used twice, is refused by the reload, which keeps the keys in force
   and logs `configuration reload failed`.
3. Give every client the new list, the line `ech-keygen` printed or
   `volto ech-config /etc/volto/ech-new.pem`. A client with the old list still
   connects until step 4.
4. When no client with the old list connects any more, or at a deadline of
   your own, remove `ech_previous_key` and reload. The reload line then reports
   `ech_previous_config_id=-`. The `connection established` line does not say
   which key a handshake used; at debug level the line `TLS handshake complete`
   carries the `ech_config_id` the client named.

A client whose list matches neither key gets no reply at all and times out, with
or without `require_ech`, so a client still holding the old list after step 4 is
cut off from that reload on.

### Requiring ECH

With `[security].require_ech = true`, a handshake that carries no ECH extension
is dropped too, so the port answers nobody who does not hold the list. Turn it on
in this order:

1. Configure every client with `ech-config` and check that each one connects.
   The startup and reload lines report `ech=true` once the key is loaded, and
   each `connection established` line reports `ech=true` for a client that
   used the list and `ech=false` for one that did not. Wait until no
   `ech=false` line is left.
2. Set `require_ech = true` and reload. The reload line then reports
   `require_ech=true`.

A client without `ech-config` then times out without an error message on
either side, except this server's debug log, which names the reason for each
dropped handshake. That includes every client that cannot be given the list at
all, such as [Apple's relay client](#apples-relay-client): leave `require_ech`
off while one of those uses the server. `require_ech` without `server.ech_key` is refused at startup,
by `--check-config` and on reload, and so is a reload that removes the key while
it is on. A rotation under `require_ech` follows the same steps, and a client
holding either key's list connects throughout it.

## sing-box

sing-box 1.15.0 or newer reaches volto through its `http` outbound with
`"version": 3`. The outbound then speaks HTTP/3, with CONNECT for TCP and
CONNECT-UDP (RFC 9298) for UDP and HTTP Basic credentials on every request,
which is the protocol volto serves to Surge. The server needs no setting for
it. sing-box 1.14 and older have no HTTP/3 in this outbound and cannot
connect.

The installer prints the outbound for its host at the end of every run, from
v1.8.9 on. Written by hand, for a server with a self-signed
certificate:

```json
{
  "type": "http",
  "tag": "volto",
  "server": "203.0.113.10",
  "server_port": 443,
  "version": 3,
  "disable_version_fallback": true,
  "username": "yourname",
  "password": "…",
  "tls": {
    "enabled": true,
    "server_name": "volto.internal",
    "certificate_sha256": ["…"]
  }
}
```

It goes into the `outbounds` array of a sing-box configuration. The smallest
configuration that uses it has one local inbound, such as `socks`, and
`"route": {"final": "volto"}`.

- **`"version": 3` is required.** The outbound's default is HTTP/2 over TCP,
  and volto listens on UDP only. `disable_version_fallback` keeps sing-box
  from trying HTTP/2 and HTTP/1.1 after an HTTP/3 attempt fails: those
  attempts go to a TCP port on which nothing listens.
- **Use the `http` outbound, not the `masque-client` endpoint.** That endpoint
  is CONNECT-IP (RFC 9484), which volto does not implement. Xray's `masque`
  outbound is CONNECT-IP too.
- **`server` is the address the client dials, and `tls.server_name` is the SNI
  it sends.** Behind a UDP relay, `server` is the relay's address and
  `server_name` stays the name on the certificate. When
  [`expected_sni`](configuration.md#security) is non-empty, that name must be
  in it.
- **`certificate_sha256` pins a self-signed certificate.** It takes the SHA-256
  of the DER-encoded certificate in base64, which is the fingerprint the
  installer prints, in another encoding:

  ```sh
  openssl x509 -in /etc/volto/cert.pem -outform der | openssl dgst -sha256 -binary | openssl enc -base64
  ```

  With a pin, sing-box accepts the certificate with that hash and checks
  nothing else about it, neither the name nor the expiry date. Carry the pin
  to the client over a channel you trust, as with Surge's fingerprint, and do
  not set `"insecure": true` in its place. For a certificate from a public CA,
  leave the pin out; sing-box then validates the chain against `server_name`.
- **UDP needs no setting.** A packet from the target that is too large for a
  QUIC datagram on the connection is dropped, as it is for every client; see
  [The capsule stream](architecture.md#the-capsule-stream).
- **Encrypted Client Hello** is the `ech` object inside `tls`. Its `config` is
  the ECHConfigList that `volto ech-keygen` and `volto ech-config` print, as
  the lines of a PEM block:

  ```json
  "ech": {
    "enabled": true,
    "config": ["-----BEGIN ECH CONFIGS-----", "AEX+DQBB…", "-----END ECH CONFIGS-----"]
  }
  ```

  With it, sing-box passes a server that runs with `require_ech = true`.

The `interop` CI job drives volto with the sing-box release that
`tests/interop/singbox/go.mod` pins, started from a configuration of this
shape: TCP with a half-close, 4 MiB in each direction, UDP, eight concurrent
UDP sessions on one connection, a refused target, missing credentials, and both
tunnel kinds through a server that requires ECH. When this section was written
the pinned release was `1.15.0-alpha.15`, because 1.15.0 itself was not yet
released. sing-box's mobile applications and its `tun` inbound were not
tested.

## Apple's relay client

volto is built for Surge and tested against sing-box, and Apple's own relay
client also works against it.
The client is the one behind `NERelay` and the `com.apple.relay.managed`
profile payload, and `Network.framework` exposes it to a single process as
`ProxyConfiguration(relayHops:)`. What was tested is that last form, on macOS
15: TCP through CONNECT, UDP through CONNECT-UDP, and an HTTP/3 fetch carried
by a CONNECT-UDP session. A configuration profile on a device was not tested.

- **Give it an HTTP/3 relay URL only.** volto has no HTTP/2 listener, so leave
  the HTTP/2 URL unset.
- **The host of the relay URL is both the address the client dials and the SNI
  it sends.** There is no separate setting like Surge's `sni=`. Use a host
  name, not an IP literal: a URL with an IP literal sends no SNI, and a
  non-empty [`expected_sni`](configuration.md#security) drops that handshake.
  The name must be in `expected_sni` when the list is non-empty, the
  certificate must cover it, and the client must trust the certificate. Behind
  a UDP relay, the name's DNS record points at the relay.
- **Send the credentials as an additional header field** on the relay:
  `Proxy-Authorization: Basic <base64 of user:password>`.
- **The URI template needs no setting.** A relay URL without a path makes the
  client use `/.well-known/masque/udp/{host}/{port}/`, which volto accepts.
- **The client offers `proxy-quic-forwarding: ?1`.** volto does not implement
  that extension and ignores the field, and the client carries on without it.
- **It works only with `require_ech = false`.** A relay configuration has no
  setting for an ECHConfigList, and the client sends no ECH extension. With a
  [`server.ech_key`](configuration.md#encrypted-client-hello) set and
  `require_ech` off it connects as before, judged by `expected_sni`. With
  `require_ech = true` every handshake of it is dropped without a reply, and
  the device reports only a timeout. A server that serves this client and
  Surge together therefore keeps `require_ech` off. Should a version of the
  client send an ECH extension of its own, such as GREASE, the gate drops that
  handshake too, because no configured key opens it, whatever `require_ech`
  says.
- **Pin a certificate, not a raw public key.** With raw public keys set, the
  client accepts only the raw public key certificate type of RFC 7250, which
  volto's TLS does not offer, and the handshake fails. Use a certificate the
  device trusts.

This client sends the first UDP payload in the same flight as its CONNECT-UDP
request. volto holds that datagram until the session exists; see
[Notes that matter in practice](configuration.md#notes-that-matter-in-practice).

## fail2ban

A failed authentication logs one stable `WARN` line carrying the source address:

```
WARN ... authentication failed ... remote=203.0.113.7:5678 username="user1" reason="credentials rejected"
```

`/etc/fail2ban/filter.d/volto.conf`:

```ini
[Definition]
failregex = ^.*authentication failed.*remote=<HOST>:\d+.*$
ignoreregex =
```

`/etc/fail2ban/jail.d/volto.conf`:

```ini
[volto]
enabled  = true
backend  = systemd
journalmatch = _SYSTEMD_UNIT=volto.service
filter   = volto
maxretry = 10
findtime = 10m
bantime  = 1h
# QUIC is UDP: the action has to ban the UDP port.
action   = iptables[name=volto, port=443, protocol=udp]
```

**Check first that the logged address actually distinguishes clients.** Any NAT
in the path rewrites it: behind a UDP relay every client appears with the relay's
address, and a server behind carrier-grade NAT can see all inbound traffic
rewritten to one gateway address. Verify by connecting yourself and comparing
`remote=` against your own public address. If they do not match, or if every
connection shares one address, banning by IP bans everyone — drop fail2ban and
rely on the connection-level limit instead, or run the ban on the machine
closest to the internet that still sees real client addresses.

That connection-level limit needs no configuration and is unaffected by topology:
after `security.max_auth_failures` failures (default 5) the whole QUIC connection
is closed, so an attacker pays for a full QUIC and TLS handshake every N guesses.
What counts as one failure, and what clears the count, is under
[`[security]`](configuration.md#security).
