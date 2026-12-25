# Deployment

volto runs on a Linux host with systemd. The installer, which `deploy.sh` runs on a first install, needs `apt-get` and refuses a host without it, so it installs on Debian and Ubuntu. On another distribution, follow the manual steps under [systemd](#systemd). A stock Ubuntu 24.04 image already carries everything the install path needs: `curl`, `tar`, `sha256sum`, `ssh-keygen`, `openssl` and systemd. `ufw` is optional, and the installer says so when it is absent. Building from source adds requirements, listed under [Building](#building).

## Installing

Two scripts ship in `script/` and in every release archive. [`script/deploy.sh`](https://github.com/vcarus/volto/blob/main/script/deploy.sh) downloads a release, verifies it, and installs it or updates to it. [`script/install-selfsigned.sh`](https://github.com/vcarus/volto/blob/main/script/install-selfsigned.sh) does the first-time setup with a self-signed certificate, and `deploy.sh` runs it on a host that has no install yet.

### With deploy.sh

On a fresh host, pipe `deploy.sh` from the repository and let it do the downloading. It resolves the newest release, downloads the archive for the host's architecture, verifies the release signature and the checksum, and runs the installer that the archive carries. The easy way is to have it ask:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh |
  sudo bash -s -- --interactive
```

`--interactive` asks for each choice of the table below, with its default in brackets, so Enter on every question installs the defaults. Where the brackets hold a word and not a value, `generated` for the password and `none` for the ECH public name, typing that word is the same as Enter. It reads the answers from the terminal, because stdin is the piped script. The password is not echoed. It then shows the choices and asks before anything is written. A run without a terminal is refused with `--interactive`, and an installed host is asked nothing.

The same install can be given as options, with no questions, which is the form for cloud-init and for scripts:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh |
  sudo bash -s -- --enable-timer --sni volto.internal --username yourname \
    --ech-public-name public.example --require-ech --sni-gate --ml-dsa --obfuscation-key --fec
```

The two forms mix: `--interactive` asks only for the choices the options and the environment left open. Without `--interactive` a first install asks at most one question, the certificate name, and only when stdin is a terminal and neither `--sni` nor `SNI` was given, as in `sudo bash deploy.sh` run from a file. The piped script never prompts, so each first-install option is either a flag or its default:

| Flag | Default | Meaning |
|---|---|---|
| `--sni NAME` | `volto.internal`, and when the run keeps a certificate the first DNS name on it | The name on the certificate, and the SNI clients send. It need not resolve. |
| `--port PORT` | `443`, and on a host with a config the port that config listens on | The UDP port to listen on. |
| `--username NAME` | `surge` | The proxy user. |
| `--password PASS` | generated | The proxy password. Leave it out; see below. |
| `--ech-public-name NAME` | none | Also set up [Encrypted Client Hello](#encrypted-client-hello), with this public name. |
| `--require-ech` | off | Drop every handshake without ECH, as under [Requiring ECH](#requiring-ech). Needs `--ech-public-name`. |
| `--sni-gate` | off | Turn on the [SNI gate](configuration.md#the-sni-gate) for the certificate name. |
| `--ml-dsa` | off | Also generate [a second chain for ML-DSA](#a-second-chain-for-ml-dsa), for `bauta`. |
| `--obfuscation-key` | off | Generate an [obfuscation key](configuration.md#obfuscation), and print a `bauta` configuration file with it. |
| `--fec` | off | Turn on [forward error correction](configuration.md#forward-error-correction) for `bauta`, and put `fec = true` in the printed `bauta` file. Needs `--obfuscation-key`. |
| `--enable-timer` | off | Install `volto-deploy` and a daily timer that keeps the host on the newest release. With `--interactive` the default is on. |
| `--interactive` | off | Ask for every choice above that was not given. |

The first five can also come from the environment as `SNI`, `PORT`, `USERNAME`, `PASSWORD` and `ECH_PUBLIC_NAME`, and the five yes-or-no choices after them as `REQUIRE_ECH`, `SNI_GATE`, `ML_DSA`, `OBFUSCATION_KEY` and `FEC`, set to `1` for yes or `0` for no. `deploy.sh --help` lists every flag. The installer of a release up to v2.3.1 does not know `--require-ech`, `--sni-gate`, `--ml-dsa`, `--obfuscation-key` or `--interactive`, and that of a release up to v2.7.0 does not know `--fec`. Given one of them with such a release, `deploy.sh` names the flag and stops before it installs anything. It cannot do the same for the environment variables, which such an installer ignores.

The run ends with the certificate's SHA-256 fingerprint and expiry date, a Surge policy line, and the same server as a sing-box outbound:

```
volto = masque, 203.0.113.10, 443, sni=volto.internal, server-cert-fingerprint-sha256=AA:BB:…:FF, username=yourname, password=…
```

Paste the line into Surge's `[Proxy]` section, or the JSON object into the `outbounds` array of a sing-box configuration. [Clients](#clients) says what each field does.

With `--obfuscation-key` the run also prints a [`bauta` configuration file](bauta.md#the-configuration-file) for this server. With `--ml-dsa` that file has the ML-DSA pin as a commented second line. The classical pin is the default. The ML-DSA pin suits a path with little loss, because the server's ML-DSA flight is about twelve datagrams. The obfuscation key in that file is printed only to a terminal, as the password is. With `--fec` that file has `fec = true` and leaves the two keys of the repair ceiling at their defaults, and the report says that FEC is on and what it costs, in a sentence of [Forward error correction](configuration.md#forward-error-correction).

**Leave the password out.** The installer then generates 18 random bytes (144 bits, 24 characters) and prints them in the policy line and the outbound when its output is a terminal. Without a terminal (a log file, the journal) both name `/etc/volto/config.toml` in place of the password. A `--password` on the command line is readable by every local user in `/proc/<pid>/cmdline` while the run lasts, and `sudo` records it in its log. To choose a password without that, set it in the environment of a root shell (`sudo -i`, then `read -rs PASSWORD && export PASSWORD`).

**The fingerprint is the clients' trust anchor.** Carry it to each client over a channel you trust, and never use `skip-cert-verify` in its place. [Self-signed with fingerprint pinning](#self-signed-with-fingerprint-pinning) says why, and [Certificates](#certificates) covers a certificate from a public CA.

**Open the UDP port.** QUIC is UDP and volto has no TCP listener; see [Firewall](#firewall).

`--enable-timer` installs the script as `/usr/local/sbin/volto-deploy` and a systemd timer that runs it daily (`OnCalendar=daily`, randomized by up to an hour, `Persistent=` so that a powered-off day is caught up). A run with nothing new to install leaves the binary, the config and the service's unit as they are. It still writes the timer's two units again, with the same text, and reloads systemd. A run started from a file whose content differs from the installed copy also installs that file as `/usr/local/sbin/volto-deploy`. A run with a newer release updates in place and rolls back on its own when the new version does not start; see [Updating](#updating). `journalctl -u volto-deploy.service` shows what each run did. A run whose release lookup or download failed ends with status 75 before it has changed the binary, the configuration or the units, and the service runs again 10 minutes later, at most 6 runs in 3 hours, so a host whose network is down at the timer's minute does not wait a day. That holds for no answer, for an error from the server and for a file the server says is not there, except a 404 for `SHA256SUMS.sig`: that says the release is unsigned, and the run refuses it with status 1. The ownership of `/etc/volto` is converged before the downloads on every run, and a retried run finds it done. Every other failed update leaves `volto-deploy.service` in a failed state while the timer stays active, which is the signal to go look. After 6 runs that all ended with 75 the service is failed too, and a start by hand inside those 3 hours needs `systemctl reset-failed volto-deploy.service` first. A run that has not ended 15 minutes after it began is stopped, and the service is left failed. The service counts as started once the script runs, so `systemctl start volto-deploy.service` returns once the run has begun and does not say how it ended; `journalctl -u volto-deploy.service` does. A run by hand is `sudo volto-deploy`, which prints what it does and ends with the run's status. Every run that writes the timer's units checks that systemd loads them, and fails with status 1 when it does not; a release that run installed stays installed.

**2.5.0 and 2.6.0 on systemd 255 or older.** Those two releases wrote a timer service that systemd 255 and older refuse, which covers Ubuntu 24.04 and 22.04 and Debian 12 (`systemctl --version` says which you have). The timer reads `active` and installs nothing, and `systemctl status volto-deploy.service` shows `bad-setting`. Run `sudo volto-deploy` twice. The first run is the copy from 2.5.0 or 2.6.0: it installs the latest release and that release's copy of the script, and it writes the refused unit once more, because a run writes the units from its own text. The second run writes the unit systemd loads, and says that it replaced one systemd had refused. A rollback to 2.5.0 or 2.6.0 installs that release's copy of the script, and its next run brings the refused unit back.

The piped copy of `deploy.sh` is trusted as far as the repository is, because it carries the key that verifies the release. [The release signature](#the-release-signature) says what is covered from the second run on.

### From a release tarball

Static musl builds for `x86_64` and `aarch64` are on the [releases page](https://github.com/vcarus/volto/releases), named `volto-<version>-<arch>-unknown-linux-musl.tar.gz`, where `<arch>` is what `uname -m` prints. Each archive unpacks to the binary, `LICENSE`, `README.md`, `script/` and `docs/`, so the installer runs from it and the pages the scripts name are on the host:

```sh
version=2.9.0                  # whatever the releases page shows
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
sudo script/install-selfsigned.sh --binary ./volto   # first install
sudo script/deploy.sh --enable-timer                 # or: install and keep it updated
```

`--verify-signature` checks that `SHA256SUMS.sig` is the release key's signature over `SHA256SUMS` and does nothing else. It needs `ssh-keygen`, and neither root nor the network. The copy of `deploy.sh` fetched here comes from the repository, so this check trusts the repository for the key. A host that already runs volto has the key in its installed script. Releases before 1.4.0 carry no `SHA256SUMS.sig`, so for them only the checksum line applies.

`--ignore-missing` lets the checksum line pass: `SHA256SUMS` lists the archive for both architectures, and without the flag the one not downloaded is reported as `FAILED open or read`. The check still fails when the archive that is present does not match.

### From source

Build as under [Building](#building), then run the installer from the checkout. Its `--binary` default is the path the build writes:

```sh
cargo build --release --locked
sudo script/install-selfsigned.sh
```

To install without the installer, follow the manual steps under [systemd](#systemd).

### What the installer does

`install-selfsigned.sh` creates the `volto` system user, installs the binary and the systemd unit, generates an EC P-384 certificate valid for ten years, derives `/etc/volto/config.toml` from [`script/config.example.toml`](https://github.com/vcarus/volto/blob/main/script/config.example.toml), opens the port in ufw if ufw is active, and starts the service. It prints the fingerprint, the expiry date, the Surge policy line and the sing-box outbound. It takes the flags of the table above, plus `-b, --binary PATH` for the binary to install (default `./target/release/volto`, or `BINARY` in the environment). Without `--sni` or `SNI`, the certificate name follows the rule under [The certificate name](#the-certificate-name), and a run whose stdin is a terminal is asked for it only where that rule leaves it open. `--interactive` asks for every first-install choice instead, on `/dev/tty`. On an installed host it asks none of them, says so, and the question for the certificate name still comes as above.

It refuses input it cannot carry through unchanged:

- A certificate name that is not a host name (letters, digits, hyphens and dots, not ending in a number).
- A username with a colon (RFC 7617), or one longer than 32 bytes (see [`[auth]`](configuration.md#auth)).
- A username or password with `"`, `\`, a control character, a comma or whitespace. These would need escaping in the TOML file, or would break the policy line, which carries the pair as `username=..., password=...`. A generated password never contains them.

Before it installs the generated `config.toml`, it asks the binary being installed whether it can load the file (`volto --check-config`). A refusal ends the run with the binary's own message. By then a first install has created the `volto` user and `/etc/volto`, and written the certificate and its key, and the ECH key and the ML-DSA pair when the run was asked for them. It has not written the config, installed the binary or the unit, or started the service. A later run keeps the user, the certificate and the keys.

`/etc/volto` belongs to root, and the service reads it through its group: the directory is `root:volto` 0750, the config and the key are `root:volto` 0640, and the certificate is `root:volto` 0644. The service user can change nothing in it. Releases before v1.6.0 gave the directory to the `volto` user. `deploy.sh` moves such a host to the new layout on the run after the first update to v1.6.0 or later, because the first update still runs the old copy of the script. A host that stays on the old copy keeps the old layout, which still works.

Re-running is safe. On a host that already has `/etc/volto/config.toml`, the config, the certificate, the user, the binary and the unit are kept, and the service is not restarted. Only a missing binary or unit is installed. The port the run opens in ufw and prints is the one the config listens on, unless `--port` names another. The installer reads that port from the `listen` value in double quotes. A run that cannot read it stops before it changes anything and names `--port`, which gets past the stop. The name the run uses and prints follows [the same rule](#the-certificate-name) as a first install. The first-install options from `--ech-public-name` on write nothing there, and the run prints the steps that do the same by hand. `--fec` prints no step when the config sets `fec = true` already. On a host that has a config it needs `--obfuscation-key` only when the config holds no obfuscation key. Its steps restart the service, because a reload does not change `fec`. On every run, the `fec = true` of the printed `bauta` file and the FEC line of the report follow the config. Two flags change what a re-run does:

- `--force` regenerates the certificate under the name of [the rule below](#the-certificate-name) and reloads the service when it runs, or starts it when it has failed, as it has after it refused a file at its start ([exit status 78](#systemd)). A service stopped by hand stays stopped. Without `--sni`, that is a name the kept config's `expected_sni` holds when it sets one, and otherwise the old certificate's name when it has one the installer accepts. It never rewrites `config.toml`, so hand edits survive. The fingerprint changes, and every client has to be given the new one.
- `--replace-binary` replaces the installed binary. It asks the new binary whether it can load the existing config, keeps the current binary and unit as `.prev`, restarts the service, and puts both back if the service does not stay up. On a host the timer keeps updated, `volto-deploy --tag` is the usual way to change the binary.

#### The certificate name

The name is the one clients send as SNI, and the installer puts it on a certificate it writes. When a kept config sets `expected_sni`, the SNI gate decides which names are answered, and the certificate does not. The client lines the installer prints pin the certificate by its SHA-256 fingerprint. So a kept certificate that does not carry the name still serves those clients.

Without `--sni` or `SNI`, the installer takes the name as follows:

1. When a kept config's `expected_sni` holds a name the installer accepts as a host name, the name is one of the gate's names. The installer takes one trailing dot off each name first, as the gate does. The name is the first DNS name of the certificate at `/etc/volto/cert.pem` that the list holds. When the certificate carries none of them, or there is no certificate, it is the first name of the list that the installer accepts. A run that writes a certificate writes it under that name.
2. When `expected_sni` lists names but none that the installer accepts as a host name, a run that keeps the certificate goes on with the certificate's name. It says that the gate holds no name it could read as a host name. A run that would write a certificate stops before it changes anything. An underscore is one such name: volto takes it, and the installer does not.
3. Otherwise the name is the first DNS name of the certificate in place that the installer accepts, whether the run keeps it or replaces it, with `--force` or because its key is missing.
4. When the run keeps a config or a certificate and none of the above gives a name, a run whose stdin is a terminal asks for it, with no default. Without an answer, a run that would write a certificate or a config stops before it changes anything and names `--sni`. A run that writes neither prints `<unknown>` as the name, and each step by hand that needs the name says that the name on the certificate goes there.
5. On a first install, `volto.internal`. A run whose stdin is a terminal offers it as the default of its question.

A name that the first three give is not asked for. The `name:` line of the report says where the name came from, a name given with `--sni` included.

When the run keeps a certificate that does not carry the name, the report says so after the `name:` line. A client that checks the name against the certificate would refuse that certificate. The installer judges this the way the server's own check does. Case does not count. A wildcard such as `*.a.example` covers exactly one more label, so it covers `b.a.example` and neither `a.example` nor `c.b.a.example`. A wildcard needs two labels after it, so `*.example` covers nothing. When the installer cannot read the kept certificate, the report says that, and not whether it carries the name.

One check comes before the run writes anything. It is for a name given with `--sni` or `SNI`, or typed at a prompt. When the run keeps a config whose `expected_sni` lists names, that name must be one of them, compared the way the SNI gate compares names. Otherwise the run stops and names both, whether it keeps the certificate or writes one. There are two ways on: pass a name the config holds with `--sni`, or add the new name to `expected_sni` and run again. The run never rewrites the kept config itself.

The installer reads `expected_sni` in the form it writes: the key at the start of its line, then an array of names in double quotes, on one line or over several. A comment may end any line of the array. A comment before the closing `]` must not hold a `]`. Other forms are ones it cannot read: names in single quotes, an escape in a name, text other than a comment after the closing `]`, and a dotted, quoted or inline key. A line that has the word `expected_sni` only in a comment or in a value is not the key, and the installer passes over it. A run that would write a certificate stops on a form it cannot read, because it cannot check the new name. Its message names the form the installer reads. A run that keeps the certificate goes on and says that it did not check.

## Firewall

QUIC is UDP, and volto has no TCP listener. A closed UDP port is the most common reason a client cannot connect:

```sh
sudo ufw allow 443/udp       # only if ufw is installed and active
sudo ss -lunp | grep 443     # confirm volto is actually listening on UDP
```

A stock Ubuntu server image has `ufw` installed and inactive. There the first line only records a rule, which takes effect once ufw is enabled, and the installer says that it found no active ufw. A minimal image has no `ufw`, and there the first line prints `command not found`. The installer reads the status of ufw in the C locale, so a host whose system language is not English is judged the same way. Open the port wherever this host filters, if it filters at all. A cloud provider's security group needs the same rule, on UDP.

## Clients

volto needs no setting for a particular client. Each client sends HTTP Basic credentials on every request, CONNECT for TCP and CONNECT-UDP for UDP.

**A client must offer a post-quantum key exchange group.** The server accepts X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768 and ML-KEM-1024, and no classical group alone. A client whose TLS offers none of them is refused with a `handshake_failure` alert, which the server logs at debug level as `QUIC handshake failed`. Each `connection established` line names the group a client chose in `group=`.

Two kinds of client cannot connect. One speaks CONNECT-IP (RFC 9484): sing-box's `masque-client` endpoint and Xray's `masque` outbound. The other has no ML-KEM group in its TLS. The system TLS of macOS 15 is one: a `URLSession` ClientHello there offers x25519, secp256r1, secp384r1 and secp521r1. So Apple's relay client (`NERelay`) on that system, which releases before 2.0.0 served, does not connect.

### Recommended setup

| Choice | Recommended | Why |
|---|---|---|
| Key exchange | X25519MLKEM768 | It is the one hybrid group that RFC 10024 registers as recommended, and Surge and sing-box offer it first with its key share, so the handshake takes no extra round trip and the client needs no setting. The server follows the client's order. A client under a policy that asks for P-384 with ML-KEM-1024 can offer SecP384r1MLKEM1024 instead. |
| Certificate key | EC P-384, signed with SHA-384 | The installer and the commands under [Certificates](#certificates) make this pair. An RSA chain can exceed what QUIC lets a server send before the client's address is validated. A post-quantum ML-DSA certificate is not recommended yet: Surge for Mac 6.13.0 refuses one, because it offers no ML-DSA signature algorithm. One can be served beside this pair to a client that asks for it: see [A second chain for ML-DSA](#a-second-chain-for-ml-dsa). |
| Trust | A pinned fingerprint for your own devices, a public CA when you own a domain | See [Certificates](#certificates). Never `skip-cert-verify`. |
| Encrypted Client Hello | On, with `require_ech = true` once every client holds the list | The name the client asks for is then encrypted, and the port answers nobody without the list. See [Encrypted Client Hello](#encrypted-client-hello). |
| Client versions | Surge for Mac 6.13.0, sing-box 1.15.0 or newer | These are the versions tested against this release. |

### Surge

Surge reaches volto through a `masque` policy. The installer prints one for its host:

```
volto = masque, 203.0.113.10, 443, sni=volto.internal, server-cert-fingerprint-sha256=AA:BB:…:FF, username=yourname, password=…
```

- The address and port are what Surge dials. Behind a [UDP relay](#running-behind-a-udp-relay) they are the relay's.
- `sni=` is the name Surge sends. When [`expected_sni`](configuration.md#security) is non-empty, the name must be on that list. Add `server-cert-verify-name=` with the name on the certificate when the address is not that name, as behind a relay with a public-CA certificate.
- `server-cert-fingerprint-sha256=` pins a self-signed certificate. Leave it out for a certificate from a public CA.
- `ech-config=` carries the ECHConfigList when the server has an ECH key; see [Encrypted Client Hello](#encrypted-client-hello).
- `username=` and `password=` are the credentials of one `[auth].users` entry.

Surge's UDP relay test sends a DNS query through the tunnel to port 53, so keep UDP/53 out of [`denied_ports`](configuration.md#security).

### sing-box

sing-box 1.15.0 or newer reaches volto through its `http` outbound with `"version": 3`, which speaks HTTP/3 with CONNECT for TCP and CONNECT-UDP for UDP. sing-box 1.14 and older have no HTTP/3 in this outbound and cannot connect.

The installer prints the outbound for its host. Written by hand, for a server with a self-signed certificate:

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

It goes into the `outbounds` array of a sing-box configuration. The smallest configuration that uses it has one local inbound, such as `socks`, and `"route": {"final": "volto"}`.

- **`"version": 3` is required.** The outbound's default is HTTP/2 over TCP, and volto listens on UDP only. `disable_version_fallback` keeps sing-box from trying HTTP/2 and HTTP/1.1 after an HTTP/3 attempt fails: those attempts go to a TCP port on which nothing listens.
- **Use the `http` outbound, not the `masque-client` endpoint.** That endpoint is CONNECT-IP (RFC 9484), which volto does not implement. Xray's `masque` outbound is CONNECT-IP too.
- **`server` is the address the client dials, and `tls.server_name` is the SNI it sends.** Behind a UDP relay, `server` is the relay's address and `server_name` stays the name on the certificate. When [`expected_sni`](configuration.md#security) is non-empty, that name must be in it.
- **`certificate_sha256` pins a self-signed certificate.** It takes the SHA-256 of the DER-encoded certificate in base64, which is the fingerprint the installer prints, in another encoding:

  ```sh
  openssl x509 -in /etc/volto/cert.pem -outform der | openssl dgst -sha256 -binary | openssl enc -base64
  ```

  With a pin, sing-box accepts the certificate with that hash and checks nothing else about it, neither the name nor the expiry date. Carry the pin to the client over a channel you trust, as with Surge's fingerprint, and do not set `"insecure": true` in its place. For a certificate from a public CA, leave the pin out; sing-box then validates the chain against `server_name`.
- **UDP needs no setting.** A packet from the target that is too large for a QUIC datagram on the connection is dropped, as it is for every client; see [The capsule stream](architecture.md#the-capsule-stream).
- **Encrypted Client Hello** is the `ech` object inside `tls`. Its `config` is the ECHConfigList that `volto ech-keygen` and `volto ech-config` print, as the lines of a PEM block:

  ```json
  "ech": {
    "enabled": true,
    "config": ["-----BEGIN ECH CONFIGS-----", "AEX+DQBB…", "-----END ECH CONFIGS-----"]
  }
  ```

  With it, sing-box passes a server that runs with `require_ech = true`.

The `interop` CI job drives volto with the sing-box release that `tests/interop/singbox/go.mod` pins, through an outbound of this shape; [Testing](architecture.md#testing) lists what it checks. sing-box's mobile applications and its `tun` inbound were not tested.

### bauta

`bauta` is the client this repository builds, for Surge on a Mac. [bauta](bauta.md) covers getting it, setting it up and its configuration file.

## Certificates

The server needs a certificate chain and its key in PEM. There are two ways to get them.

### ACME with DNS-01

The right choice when you own a domain and want clients to need no extra configuration. When the domain's A record points at a UDP relay rather than at the server, HTTP-01 and TLS-ALPN-01 cannot validate, because they are answered at the address the record names. DNS-01 is the only usable challenge:

```sh
sudo apt install -y certbot python3-certbot-dns-cloudflare   # or your provider's plugin
sudo certbot certonly \
  --dns-cloudflare --dns-cloudflare-credentials /root/.secrets/cloudflare.ini \
  --key-type ecdsa --elliptic-curve secp384r1 \
  -d example.com
```

`--key-type ecdsa` is not only a performance preference. Until a client's address is validated, QUIC lets a server send at most three times the bytes it received (RFC 9000 §8.1, roughly a 3600-byte budget). An RSA chain can exceed that and cost the handshake an extra round trip; an ECDSA chain fits comfortably. `--elliptic-curve secp384r1` asks for a P-384 key where certbot's default is P-256.

The symlinks under `/etc/letsencrypt/live/` are readable by root only, so rather than pointing volto at them, have the renewal hook copy the files into `/etc/volto` and reload:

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

The right choice for a handful of your own devices when maintaining a domain and DNS-01 credentials is not worth it. The client verifies one specific certificate by its SHA-256 fingerprint instead of a chain.

The installer generates this certificate; see [Installing](#installing). Generating the certificate by hand instead:

```sh
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha384 \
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

Clients match the name against the SAN, not the CN, so the SAN must be present even though the name is fictional. The name need not resolve: the client connects to an address and uses this only as the SNI and the name to match.

What pinning changes, and why each point matters:

- **The fingerprint is the trust anchor.** Generate it on the server, and carry it to each client yourself. If it arrives over a channel someone else can rewrite, an attacker can supply their own fingerprint, and pinning protects nothing.
- **The private key never leaves the machine.** Not into backups, not into chat.
- **There is no revocation.** If the key may have leaked, the only remedy is regenerating (`--force`) and updating the fingerprint on every client by hand.
- **Track the expiry date yourself.** A pinning client usually skips validity and hostname checks, so an expired certificate may fail silently and only surface after a client update. The installer prints the date; put it in a calendar.
- **Never use `skip-cert-verify` instead of pinning.** It disables the server's identity check, and Basic credentials are sent on *every* request, so a man in the middle collects the username and password on first use.

### A second chain for ML-DSA

The server can hold a second chain, whose leaf has an ML-DSA key, beside the one in `server.cert`. A third-party client is served as before: it offers a signature algorithm the key in `server.key` signs with, so it gets the chain in `server.cert`, byte for byte the same. Only a client that offers ML-DSA and nothing else gets the second chain. `volto ml-dsa-keygen` generates a self-signed ML-DSA pair on the host, defaulting to ML-DSA-87. It uses the AWS-LC that is built into the binary, so the version of the host's OpenSSL does not matter:

```sh
sudo volto ml-dsa-keygen --name volto.internal \
  --cert /etc/volto/ml-dsa-cert.pem --key /etc/volto/ml-dsa-key.pem
```

Pass `--algorithm` to choose another FIPS 204 parameter set: `ml-dsa-87` (the default), `ml-dsa-65` or `ml-dsa-44`. The server loads all three with `server.ml_dsa_cert` and `server.ml_dsa_key` without any extra server setting. On a lossy path, `ml-dsa-44` cuts the server's handshake flight from twelve datagrams to seven, and when `bauta` sets `server.ml_dsa_algorithm = "ml-dsa-44"` it also cuts its ClientHello from four datagrams to three.

The certificate has the profile of the `openssl req` command under [Self-signed with fingerprint pinning](#self-signed-with-fingerprint-pinning): the name in `--name` as its CN and its one DNS subjectAltName, `CA:FALSE`, `digitalSignature` and `serverAuth`. It is valid for 3650 days, or for the number of days `--days` gives. The key file is PEM PKCS#8. Run as root in `/etc/volto`, the command creates the key file `root:volto` 0640 and the certificate 0644, so no `chown` or `chmod` is needed. It never replaces an existing file, and when either file exists it writes nothing.

On a first install, `--ml-dsa` runs this command with the certificate name and writes `ml_dsa_cert` and `ml_dsa_key`, and the report prints the ML-DSA pin beside the classical one.

The command prints the certificate's SHA-256 fingerprint on stdout, the value for the client, and the expiry date on stderr. Put the date in a calendar, as for the classical certificate.

To read the two values again later, `openssl x509` of any version in use will do, because it reads the certificate without using its key:

```sh
openssl x509 -in /etc/volto/ml-dsa-cert.pem -noout -fingerprint -sha256   # for the client
openssl x509 -in /etc/volto/ml-dsa-cert.pem -noout -enddate               # the expiry
```

Then set `ml_dsa_cert = "/etc/volto/ml-dsa-cert.pem"` and `ml_dsa_key = "/etc/volto/ml-dsa-key.pem"` under `[server]` and reload. Check that the journal says `configuration reloaded` with `ml_dsa_cert=/etc/volto/ml-dsa-cert.pem` right after `cert=`. The field is `ml_dsa_cert=-` when no pair is set, so a reload that removes the pair shows the dash. A pair the service cannot load is refused by the reload, which keeps the chains in force and logs `configuration reload failed`. The startup line `accepting QUIC connections` carries the same two fields, so a restart shows it too. The points under [Self-signed with fingerprint pinning](#self-signed-with-fingerprint-pinning) hold for this pair too.

## Encrypted Client Hello

ECH is optional. Without a key the server runs plain TLS 1.3; with one, a client that holds the server's ECHConfigList sends its real server name encrypted, and only the key's public name travels in the clear.

**On a first install the installer does it in the same run.** Give `--ech-public-name <name>` to `install-selfsigned.sh`, or to `deploy.sh`, which passes it on:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh |
  sudo bash -s -- --enable-timer --username yourname --ech-public-name public.example
```

It generates `/etc/volto/ech.pem` with that public name, writes `ech_key` into the new `config.toml`, and prints the Surge policy line with `ech-config` in it and the sing-box outbound with an `ech` object. The list is printed only to a terminal, as the password is; a run without one prints the command that shows it. On a host that already has a `config.toml` the option writes nothing and the run prints the steps below, because that file is never rewritten. Once the config names an ECH key, by either route, every run of the installer prints the policy line and the outbound with the current key's list, which is also how to get them again after a key rotation.

**By hand, on a host that is already installed.** Generate the key on the host, so the private key never leaves it. `/etc/volto` belongs to root, so the key is written as root and given to the service's group, as the other files there are. `ech-keygen` run as root in that directory creates the file `root:volto` 0640 itself; the last two lines make sure of it with a release that does not:

```sh
sudo volto ech-keygen --public-name public.example --out /etc/volto/ech.pem
sudo chgrp volto /etc/volto/ech.pem
sudo chmod 0640 /etc/volto/ech.pem
```

It prints the ECHConfigList as one base64 line; `volto ech-config /etc/volto/ech.pem` prints it again later. Point `server.ech_key` at the file and reload. The reload line `configuration reloaded` then carries `ech=true` with the key's `ech_config_id` and `ech_public_name`, and `ech_previous_config_id=-`, because no previous key is configured. The startup line `accepting QUIC connections` carries the same fields after a restart.

The public name is what an observer sees, so choose a name that says nothing about this server. It does not go into `[security].expected_sni`, and the real name stays there. What `ech-keygen` accepts as a public name, why it stays off that list and what each ClientHello gets are under [Encrypted Client Hello](configuration.md#encrypted-client-hello).

Keep the ECHConfigList as private as a password. The server never publishes it, and that is what lets the gate treat it as a credential.

In Surge, the list goes into the policy's `ech-config`. `sni` then names the real server and travels inside the encryption, while the public name is what goes on the wire:

```
volto = masque, 203.0.113.10, 443, sni=example.com, server-cert-verify-name=example.com, ech-config=AEX+DQBB…, username=user1, password=…
```

In sing-box, the list goes into `tls.ech.config` as the lines of a PEM block, shown under [sing-box](#sing-box).

### Rotating the ECH key

The server accepts a previous key beside the current one, [`[server].ech_previous_key`](configuration.md#rotating-the-key), so a rotation changes the server first and the clients after it, and no client is cut off in between:

1. Generate the new key with `--replaces` naming the current key file. The server picks the key by the config_id a ClientHello names, so two keys with one config_id are refused, and `--replaces` gives the new key a config_id other than the current key's. It also gives it the current key's public name and `maximum_name_length`. Add `--public-name` only when the name is meant to change: the public name is sent in the clear, and with two names an observer sees both during the rotation. `--replaces` names the file `ech_key` points at now and `--out` a file that does not exist yet, so the second rotation needs other file names than this example; a date in the name keeps them apart.

   ```sh
   sudo volto ech-keygen --replaces /etc/volto/ech.pem --out /etc/volto/ech-new.pem
   sudo chgrp volto /etc/volto/ech-new.pem
   sudo chmod 0640 /etc/volto/ech-new.pem
   ```

2. In `[server]`, set `ech_key` to the new file and `ech_previous_key` to the old one, and run `systemctl reload volto`. Check that the journal says `configuration reloaded` with the new key's `ech_config_id` and the old key's `ech_previous_config_id`. A key the service cannot read, or a config_id used twice, is refused by the reload, which keeps the keys in force and logs `configuration reload failed`.
3. Give every client the new list, the line `ech-keygen` printed or `volto ech-config /etc/volto/ech-new.pem`. A client with the old list still connects until step 4.
4. When no client with the old list connects any more, or at a deadline of your own, remove `ech_previous_key` and reload. The reload line then reports `ech_previous_config_id=-`. The `connection established` line does not say which key a handshake used; at debug level the line `TLS handshake complete` carries the `ech_config_id` the client named.

A client whose list matches neither key gets no reply at all and times out, with or without `require_ech`, so a client still holding the old list after step 4 is cut off from that reload on.

### Requiring ECH

With `[security].require_ech = true`, a handshake that carries no ECH extension is dropped too, so the port answers nobody who does not hold the list. Turn it on in this order:

1. Configure every client with `ech-config` and check that each one connects. The startup and reload lines report `ech=true` once the key is loaded, and each `connection established` line reports `ech=true` for a client that used the list and `ech=false` for one that did not. Wait until no `ech=false` line is left.
2. Set `require_ech = true` and reload. The reload line then reports `require_ech=true`.

On a first install, `--require-ech` with `--ech-public-name` sets it from the start, which suits a host whose clients all get the list with the rest of their configuration.

A client without `ech-config` then times out without an error message on either side, except this server's debug log, which names the reason for each dropped handshake. That includes every client that cannot be given the list at all: leave `require_ech` off while one of those uses the server. `require_ech` without `server.ech_key` is refused at startup, by `--check-config` and on reload, and so is a reload that removes the key while it is on. A rotation under `require_ech` follows the same steps, and a client holding either key's list connects throughout it.

## Running behind a UDP relay

volto needs no special configuration to sit behind a plain layer-4 UDP forwarder, because TLS terminates only at volto itself. The relay moves opaque UDP packets and holds no key material. Three things are worth knowing:

- **Keep the relay's UDP conntrack timeout above the keep-alive interval.** On Linux `nf_conntrack_udp_timeout` defaults to 30 seconds. volto sends keep-alives every 20 seconds by default, which refreshes the mapping in time; if your relay expires entries faster, lower `keep_alive_interval` well under that value and lower `max_idle_timeout` with it (the keep-alive must stay below half the idle timeout, and volto refuses to start otherwise).
- **Issue certificates with DNS-01** when the domain's A record points at the relay. The other challenge types validate against that address and cannot reach volto; see [ACME with DNS-01](#acme-with-dns-01) above.
- **Point the client at the relay's address, and the certificate name at the domain.** In Surge that is `sni=` plus `server-cert-verify-name=`:

  ```
  volto = masque, 203.0.113.10, 443, sni=example.com, server-cert-verify-name=example.com, username=user1, password=…
  ```

  In sing-box, `server` is the relay's address and `tls.server_name` the domain; see [sing-box](#sing-box).

One consequence to plan for: every client then reaches volto from the relay's address, so per-IP banning at the server cannot distinguish them; see [fail2ban](#fail2ban).

A second one: the rule that refuses a tunnel to one of this host's own addresses cannot see the relay's, because no interface here carries it, so a target that names the relay is judged like any other public address. See [`[security]`](configuration.md#security).

## Updating

`volto-deploy`, the copy of `deploy.sh` that `--enable-timer` installs, resolves the newest release (or the one given with `--tag`), downloads the archive for the host's architecture, verifies the release signature and the archive's checksum, and then does whichever of three things the host needs:

- **No install yet** (`/etc/volto/config.toml` absent): it runs the bundled `install-selfsigned.sh`; see [Installing](#installing).
- **Older version installed**: it asks the release it is about to install whether it can load this host's `/etc/volto/config.toml`, and stops if it cannot (see [Before the swap](#before-the-swap)). Otherwise it keeps the current binary at `/usr/local/bin/volto.prev` and the current unit at `/etc/systemd/system/volto.service.prev`, installs the new ones and restarts. If a step of the swap or the restart fails, which under `Type=notify` includes a server that never reports ready, both are restored, systemd is reloaded, the service is started, and the run fails. If the service is not running a few seconds later, both are restored and systemd is reloaded the same way, the service is restarted, and the run fails. A signal in that window (a Ctrl-C, a dropped SSH session, a stop of the timer's service) restores both as well, and the service is started, or restarted once the restart has begun. The unit is covered because it is refreshed on every update and carries the hardening directives an older host is most likely to reject.
- **Already on that version**, with the config and the unit in place: it exits and changes nothing. The decision compares version strings only, so a binary that reports the wanted version is left in place whatever its bytes are.

Deleting `/etc/volto/config.toml` and running again is the supported way to regenerate the config. The certificate and the system user are kept, so the fingerprint does not change. The new config, and an ML-DSA certificate the run makes, take the first DNS name of the kept certificate that the installer accepts, or the name typed on a terminal when there is none. Without either, the run stops before it changes anything and asks for the certificate's name with `--sni`. That run has to be made from a terminal or with `PASSWORD` set, because the new config gets a new password and a run without a terminal, such as the timer's, refuses to generate one that nobody would see.

`--dry-run` prints which of the three a run would pick and stops. It needs `--tag`, since resolving the newest release is a network call.

`--force` takes the download, verify, install and restart path even when the installed version already matches. It needs `--tag`, keeps the rollback guard, and rewrites neither the config nor the certificate. It is for a binary that reports the wanted version with other bytes than the release's: the version check reads the version string alone, so such a binary stays until a run is forced.

Every run except `--dry-run` and `--verify-signature` holds a lock on `/run/volto-deploy.lock`, so a run started by hand while the timer's run is going fails at once and changes nothing.

### The release signature

Every release from 1.4.0 on carries `SHA256SUMS.sig`, a signature over `SHA256SUMS` made with the release key. `deploy.sh` carries the public half of that key in its `RELEASE_SIGNER` line and verifies the signature with `ssh-keygen -Y verify` before it reads a checksum. The private half is not stored on GitHub. The release workflow builds the tarballs, attests their provenance and leaves a draft; the maintainer verifies the attestation, signs and publishes. Control of the repository or of the release page is therefore not enough to produce a release that a host installs: the release also needs the maintainer's signature.

The maintainer checks the attestation before signing, and not the build's inputs. The attestation says that the release workflow built the tarballs from the tagged commit, and it says nothing about what that build fetched. A host's install therefore rests on the release key, on the tagged commit, on GitHub's runner and the stable Rust compiler and cargo its image carries (rustup replaces them in the run only when a newer stable has been released), and on what the build fetched while it ran: the crates that `Cargo.lock` names, which cargo checks against the lockfile's checksums; the target's standard library, and the standard library's source that `cross` adds, which rustup checks against its channel manifest; the `cross` program, checked against a digest in the release build action; the `cross` build images, named by digest; and the actions the workflow runs, each pinned to a commit. The build restores no Actions cache, so nothing that another workflow run wrote enters a release.

**A change of release key takes two releases.** `deploy.sh` has a second line, `RELEASE_SIGNER_NEXT`, which is empty unless a change is under way, and a signature by the key it names is accepted as one by `RELEASE_SIGNER` is. The first release of a change is signed with the current key and names the new one in `RELEASE_SIGNER_NEXT`, so a host that installs it trusts both. The second is signed with the new key and names it as `RELEASE_SIGNER`. A host still on a release from before the first cannot verify the second, and its run says so and changes nothing; install the first by `--tag`, then update. The key is ECDSA P-384 from 2.1.0. Releases 1.4.0 to 2.0.1 were signed with an Ed25519 key. Release 2.0.1 named the P-384 key as the next one, so a host on a release before 2.0.1 installs 2.0.1 by `--tag` first.

**A rollback across the change runs the older script.** The script of 2.1.0 trusts the P-384 key alone, so it refuses the signature of every release from 1.4.0 to 2.0.1. On a host that runs 2.1.0, `volto-deploy --tag` with one of those tags therefore stops before it installs anything. To go back to one of them, run that release's own copy of the script, which is at its tag, with `--tag`. For 2.0.1:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/v2.0.1/script/deploy.sh |
  sudo bash -s -- --tag v2.0.1
```

That run verifies the release with the keys of the copy that runs, which for 2.0.1 are the Ed25519 key and the P-384 key. It then installs the binary as any update does, after the check in [Before the swap](#before-the-swap). It installs the release's copy of the script as `/usr/local/sbin/volto-deploy` only when the timer's unit file is present or `--enable-timer` is given. Otherwise the installed copy stays the one from 2.1.0. The run does not enable a disabled timer unless `--enable-timer` is given. A host with the timer enabled installs the latest release again at its next run, so for a rollback that should last, run `sudo systemctl disable --now volto-deploy.timer` first.

A release whose signature is missing or wrong is refused, and the running service is left alone. The daily timer has no way around that. The script reads `SHA256SUMS` itself and does not hand it to `sha256sum --check`: every line must be exactly a digest, two spaces and an archive name, and exactly one line must name the archive being installed.

Releases before 1.4.0 have no `SHA256SUMS.sig`. `--allow-unsigned` installs one of them, and needs `--tag`, so it applies to one named release:

```sh
sudo volto-deploy --tag v1.3.7 --allow-unsigned
```

With the flag nothing but the release page vouches for that release: the checksum list comes from the same page as the archive. The flag is refused for 1.4.0 and every later release, so removing a signature from the release page does not make a signed release installable. A signature that is present and does not verify is refused with or without the flag. After such an install the copy at `/usr/local/sbin/volto-deploy` is left as it was: the script a release from before signing carries verifies nothing, and installing it would end the check for every later release. For the same reason a run with `--enable-timer` enables no timer when there is no copy to install, which is the case for a piped run that installs an unsigned release. That run installs the release first, and then ends with status 1.

What the signature does not cover is the first run. The one-line bootstrap pipes `deploy.sh` from the repository, so on a bare host the key is whatever that copy says, and the timer units it writes come from its own text. From then on the installed copy at `/usr/local/sbin/volto-deploy` is owned by root. A run replaces it from a release whose signature it has verified, which is also how a new key would reach a host, or from the file the run itself was started from; a piped run has no such file and replaces nothing.

### Before the swap

On every update, and on a rollback above all, the script asks the binary it is about to install whether it can load the configuration this host already has:

```sh
volto --check-config --config /etc/volto/config.toml
```

The check runs with the `RUST_LOG` the service unit sets, or without one when the unit sets none (see [Logs](#logs)). If the answer is no, nothing is installed, the running service is not touched, and the run fails with the candidate's own message, with file, line and column, on stderr. Asking before the swap is the only time the answer is worth having: afterwards the service is already down, and the guard below has restored the release you were trying to leave.

Whether the candidate can be asked at all is decided by looking for the flag in its own `--help`, not by running it and reading how it fails, so a release from before the flag existed is never mistaken for a bad configuration. Such a release goes unchecked, so a rollback *past* the release that introduced `--check-config` has only the advice below. A candidate this host cannot execute at all, such as a binary built for another architecture, has no `--help` to read and is refused before the swap.

### Rolling back

Rolling back is the same flow pinned to an older release:

```sh
sudo volto-deploy --tag v1.4.0
```

A release before 1.4.0 is not signed and needs `--allow-unsigned` beside `--tag` (see [the release signature](#the-release-signature)).

Add `--force` when the host already reports the version being pinned to. The convergence check compares version strings, so without it that run is a no-op and the binary on the host stays where it is.

It is also the one flow nobody rehearses, so the script states the two things that go wrong on the way back before it does anything about them.

**The config file goes back with nothing.** The script never rewrites `/etc/volto/config.toml` or the certificate, which belong to `install-selfsigned.sh`'s first run and to you afterwards. An older volto refuses a key added after it, refusing the *whole* file rather than the key, so the service does not start at all. Before pinning, comment out every key introduced after the target release; for anything older than v0.4.5 that includes `mtu_upper_bound`, which every install carries. On a rollback the check above catches this first, when the target release is new enough to be asked. [Version compatibility](configuration.md#version-compatibility) says which key arrived when, why every install carries `mtu_upper_bound`, and what the startup error looks like and how to act on it.

The script's own guardrail does not help here, and reads backwards if you are not expecting it: when the newly installed binary is not running a few seconds later, the previous binary and the previous unit are both restored, which on a rollback is the release you were trying to leave.

**The unit goes back with the binary.** A release from before `Type=notify` never reports ready, and under the current unit its start fails after `TimeoutStartSec=`. `volto-deploy` installs the unit of the release it installs, so a rollback through it is safe. A rollback by hand has to restore `/etc/systemd/system/volto.service.prev` together with `/usr/local/bin/volto.prev` and run `systemctl daemon-reload` before the restart:

```sh
sudo install -m 0755 /usr/local/bin/volto.prev /usr/local/bin/volto
sudo install -m 0644 /etc/systemd/system/volto.service.prev /etc/systemd/system/volto.service
sudo systemctl daemon-reload
sudo systemctl restart volto
```

**`--tag` is not a pin.** The script carries no version pin of its own; a run without `--tag` moves the host forward to the newest *published* release. So a rollback left alone is undone by the next timer tick, within a day. Hold it with

```sh
sudo systemctl disable --now volto-deploy.timer
```

**A run without `--tag` never goes back.** When the release marked latest is older than the installed one, the run refuses and fails, and the timer's unit shows it. "Latest" is a mark on the release page that can be moved to any older release, and an older release still carries a valid signature, so without the refusal a host could be walked back to a release with a known defect. Deleting a bad release from the releases page therefore rolls no host back: it stops hosts that have not yet taken it from taking it, and each host that has is rolled back by hand with `--tag`.

## systemd

The shipped unit is [`script/masque.service`](https://github.com/vcarus/volto/blob/main/script/masque.service). Manual installation:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin volto
sudo install -m 0755 target/release/volto /usr/local/bin/volto
sudo install -d -o root -g volto -m 0750 /etc/volto
sudo install -o root -g volto -m 0640 script/config.example.toml /etc/volto/config.toml
sudo install -m 0644 script/masque.service /etc/systemd/system/volto.service
sudo systemctl daemon-reload
sudo systemctl enable volto
```

`enable` without `--now` on purpose: the service is not started yet. Then edit `/etc/volto/config.toml`: set the `cert`/`key` paths and **set `[auth].users`**. An empty user list means no authentication at all, and the password the example ships is a placeholder published in this repository and in every release tarball, so a server started before this edit accepts a credential anybody can read. The server warns about both at startup and refuses neither, so the order of these two steps is what keeps the port shut until the file is right.

The file holds the passwords in clear text, and `obfuscation_key` when one is set. The server warns at startup, on every reload and in `--check-config` when the file is readable by every user on the host (a mode with the `o+r` bit, such as 0644 from a copy made under umask 022); `chmod o-r /etc/volto/config.toml` clears it. The group-readable 0640 installed above draws no warning.

The private key files get the same check at the same three times: `server.key`, `server.ml_dsa_key`, `server.ech_key` and `server.ech_previous_key`. A key file whose mode lets every user read or write it (the `o+r` or `o+w` bit) draws one warning that names the configuration key, the path and the mode. The check reads the mode alone, never what the file holds. `chmod o= <file>` clears it. It is a warning and never a refusal, so a host that starts today still starts. Access for the group draws nothing: the installer gives each key mode 0640 under the group `volto`, through which the service reads it, and `volto ech-keygen` and `volto ml-dsa-keygen` write 0600, or 0640 into a directory such as `/etc/volto`.

Start it once that edit is made:

```sh
sudo systemctl start volto
```

The unit runs as a fixed system user rather than with `DynamicUser=yes`: the files in `/etc/volto` are granted to its group (`root:volto`, key mode 0640), and a reload reads them again from the paths the config names. A dynamic user has no stable group to grant them to; each file would have to be passed with `LoadCredential=` instead. `AmbientCapabilities=CAP_NET_BIND_SERVICE` allows binding a low port without root. The rest of the unit is standard systemd hardening: `ProtectSystem=strict` with no writable path, `UMask=0077`, `ProcSubset=pid`, a `@system-service` syscall filter without `@resources`, and no new privileges.

The unit is `Type=notify`. volto sends `READY=1` to the socket systemd names in `NOTIFY_SOCKET` once its UDP listener is bound, and systemd counts the start as done from that message on. So when `systemctl start` or `restart` returns 0, the port is bound and the accept loop is about to run. A binary that cannot be executed still fails the start at once, and so does a server that exits during startup. A start that has sent nothing after `TimeoutStartSec=15` fails, and systemd stops the process: startup reads a few files and binds one socket, so a start that takes that long will not finish. Outside systemd, with no `NOTIFY_SOCKET`, nothing is sent and nothing is logged. When the variable is set and the socket cannot be used, the server logs one warning (`log_id=wkj009dk`, `log_id=h6ro04gv` or `log_id=kyd7134y`) and serves without notifications. While systemd's queue for that socket is full, which is most likely at boot, `READY=1` is tried again for up to 5 s before `log_id=kyd7134y` is written, and the accept loop starts after it.

Rolling back to a release from before `Type=notify` needs its unit too; see [rolling back](#rolling-back).

The QUIC endpoint can stop while no shutdown was asked for: quinn ends it when the socket's receive call fails with an error other than a connection reset. Nothing can be served after that, so the server logs `log_id=9lq1eh39` at `err` and exits with status 1, and `Restart=on-failure` starts it again after `RestartSec=`. A panic in the server's own code on the receive path ends the endpoint the same way, after one line with `log_id=5oyrlnag` and `side="receive"`: the state that path keeps belongs to every connection, so the server does not go on with it. A panic that belongs to one connection ends that connection and not the process: in the congestion controller (`log_id=pwvkbp0x`, written as the count doubles with `panics=`) or in a task that serves the connection's HTTP/3 streams (`log_id=7dbwuq34`, written as the count doubles with `panics=`), the connection is closed with `H3_INTERNAL_ERROR`. After a controller panic the close and its line follow unless quinn had already replaced the connection's path, and with it the controller, for a migration; the connection then goes on under the new controller with no line. A panic while sending drops that datagram (`log_id=8vd0bqqa`, written as the count doubles). A panic in the TLS code that AWS-LC calls during a handshake ends that handshake: the peer is told `internal_error`, the server logs `log_id=q3v8ktd2` at `err` with the peer's address, written as the count doubles, and the next handshake is served as usual. The seventeenth panic while sending in one process ends the endpoint as a panic while receiving does, with `log_id=5oyrlnag` and `side="send"`, so the process exits in order and is restarted. Each panic, every caught one included, also leaves the panic's own message on standard error, a line that contains `panicked at`.

A start that fails exits with one of two statuses, and the unit treats them differently:

| Why the start failed | Status | What systemd does |
|---|---|---|
| A file was read and refused, and refused again when it was read a second time 2 s later: the configuration does not parse or validate, a certificate or a key does not parse, a key does not match its certificate, an ECH key file is refused | 78 (`EX_CONFIG`) | Does not restart. `RestartPreventExitStatus=78` leaves the unit `failed` |
| Anything else: a refused file that was not refused at the second reading, a file that cannot be read at all (not found, a permission, an I/O error), an address that is not configured or is in use | 1 | Restarts after `RestartSec=5s` |

A file can be refused because a writer is in the middle of it: a renewal hook that copies the certificate and then the key leaves a new certificate beside the old key for a moment, and a file rewritten in place can be read short. So a start that refuses a file writes the error, waits 2 s and reads the configuration and every file it names again, by the same code and binding nothing. When that second reading is not refused, the files changed between the two readings: one more line says so, the exit status is 1, and the unit starts the server again on the files as they are now. A file refused at both readings cannot load on any later start until it is edited, so restarting every 5 s would only repeat the same error, and the unit would read `activating (auto-restart)` for good. With 78 it reads `failed`, `systemctl --failed` lists it, and `journalctl -u volto -p err` has the reason once. After the edit, start it again with `systemctl restart volto`; `systemctl reload volto` does not start a service that is not running. A failure with status 1 can clear without an edit: a file system that is mounted later, an address that is configured late at boot, a port another process lets go of. So the unit keeps restarting it. `volto --check-config` keeps its own statuses: 0 when the file loads, 1 when it does not, and 2 for a command line it does not accept.

`volto-deploy` reads none of these statuses. A restart that fails, with either status, fails its `systemctl restart`, and the run restores the previous binary and unit and runs `systemctl start`, which starts a `failed` unit at once.

### Logs

To change what the server writes while it runs, change `[log] level` in the configuration file and reload. The reload replaces the filter and closes no connection. [`[log]`](configuration.md#log) gives the values `level` accepts, and [Lines for an investigation](configuration.md#lines-for-an-investigation) the debug targets worth turning on for a while.

`RUST_LOG` in the unit overrides `level` without editing the config:

```ini
# /etc/systemd/system/volto.service.d/debug.conf
[Service]
Environment=RUST_LOG=volto=debug,quinn=info
```

The server reads `RUST_LOG` once, at startup, and it wins over `log.level` until the next restart. A reload then leaves the filter alone and warns that `RUST_LOG` overrides a changed `log.level`. So a level that is to change while the server runs belongs in the file. `RUST_LOG` is held to the rule `level` is held to: a value that turns this server's own lines off, such as `off` or a lone `quinn=debug`, stops the start with an error. Write `info,quinn=debug` to raise another crate and keep this server's lines.

The update check covers the unit's value. `volto-deploy` and `install-selfsigned.sh --replace-binary` read the `RUST_LOG` the unit sets (from `Environment=` and from the files `EnvironmentFile=` names) and run `volto --check-config` with it, so a value the new release refuses stops the update before the swap, with the old binary still running. A value that systemd prints quoted, or that holds a quote or a backslash, is not read: the check then runs without it and the run says so.

Log lines carry a syslog priority when systemd is reading them, so journald's own severity filter works rather than needing a text search. The reason a start failed is filed at `err` the same way, and so is a panic's message, every line of it, which keeps the standard library's `thread '…' panicked at` text so that a search for `panicked` still finds it:

```sh
journalctl -u volto -p warning --since -24h
```

A runbook or an alert matches on a line's `log_id` rather than on its words. This selects the warning a connection that ended badly writes, and nothing else:

```sh
journalctl -u volto --since -24h | grep log_id=9pds6tk6
```

A connection that has not authenticated can write five lines of its own: `connection established` (`log_id=7l4svyo3`), `authentication failed` (`log_id=3gmzhaq7`), `closing the connection after repeated authentication failures` (`log_id=4fmkbtxl`), and its closing line, `connection closed` (`log_id=8ro19wv6`) or `connection closed with error` (`log_id=9pds6tk6`). Each is bounded per connection. A flood of handshakes would still write more of them than journald's default allowance of 10,000 lines in 30 s for a service, and journald would then drop the server's other lines with them. So while their connection has not authenticated, these lines share one budget for the whole process: 50 lines a second, with a burst of 300. Past the budget a line is counted and not written. A line of a connection that has authenticated is always written. So is every line at `err`, every start, reload and shutdown line, every other line of the server, and every line of another crate, which has its own rule (see [`[log]`](configuration.md#log)). The level does not change this: at `debug` the same lines are withheld, and the lines written only at `debug` are not. The rate, the burst and the period below are constants in the code, with no configuration key.

At most once every 10 s, and only when a line was withheld, the server writes one summary at `warning` (`log_id=q2piagmb`). It carries `withheld=`, the number of lines withheld since the last summary, and then the same count for each of the five lines: `withheld_7l4svyo3=`, `withheld_3gmzhaq7=`, `withheld_4fmkbtxl=`, `withheld_8ro19wv6=` and `withheld_9pds6tk6=`. Each field is written, zero included:

```sh
journalctl -u volto --since -24h | grep log_id=q2piagmb
```

Pre-handshake refusals (obfuscation clock skew or invalid tags, SNI or ECH gate drops, and connection-cap refusals) and failed or timed-out QUIC handshakes are logged individually at `debug`. Every 60 s, and only when at least one refusal occurred during that interval, the server writes one summary at `info` (`log_id=m4r8k2p9`) carrying `total=` and the per-class delta counts (`mask_time`, `mask_other`, `gate_ech_required`, `gate_ech_failed`, `gate_sni`, `gate_replay`, `gate_other`, `full_refused`, `handshake_failed`, `handshake_timeout`).

To inspect live endpoint counts on demand without restarting or disturbing open tunnels, send `SIGUSR1` (`systemctl kill -s USR1 volto`). The server writes one snapshot at `info` (`log_id=p6n3v8t4`) with `open_connections`, `living_slots`, `closing_slots`, `unauthenticated_charge`, `fec_flows`, and the cumulative refusal counters since startup. A burst of `SIGUSR1` signals is rate-limited to at most one snapshot per second:

```sh
journalctl -u volto --since -1m | grep log_id=p6n3v8t4
```

See [`[log]`](configuration.md#log) for the rest of the line format.

`volto --diagnostics --config /etc/volto/config.toml` prints a support bundle with the passwords redacted; see [collecting a support bundle](configuration.md#collecting-a-support-bundle).

### The watchdog

The unit sets `WatchdogSec=60`, and systemd passes it to volto as `WATCHDOG_USEC`. volto sends `WATCHDOG=1` once right after `READY=1` and then every half of that, 30 s. When 60 s pass without one, systemd counts the service as failed, sends it `SIGABRT`, and `Restart=on-failure` starts it again after `RestartSec=`. So a server that has stopped is detected between 30 and 60 s after it stopped, and every connection it still held is cut.

The keep-alive is sent from the same future as the accept loop, on the thread that runs it, and its timer is turned by the runtime's worker threads. Before each one it takes the lock of the QUIC endpoint once, which quinn's endpoint driver holds for each of its polls, and every packet goes through that driver. It therefore stops when the accept loop's thread is stuck, when every worker is stuck, and when the endpoint driver is stuck inside a poll. A driver that runs holds the lock for one poll, which quinn keeps short, so a busy endpoint does not delay the keep-alive by anything near the 30 s period. What it does not cover, on purpose: a blocking pool whose every thread waits on a name lookup, and one connection whose own tasks wait on each other. Both are partial failures that leave the other connections working, and a restart would cut all of them.

Why 60 s: RFC 9000, section 10.1, closes a connection silently once it has been idle for longer than the smaller of the two endpoints' `max_idle_timeout` values, raised to three probe timeouts when those are longer. Surge advertises 30 s. A server that stopped is detected no sooner than 30 s after its last packet. By then such a client has discarded its connections, unless three of its probe timeouts add up to more than 30 s, so the restart ends nothing that was still usable. A shorter value would cut connections that a brief stall of the host would have left alive.

A watchdog timeout shows in the journal as systemd's own lines for the unit, a `Watchdog timeout` line and then the kill with `SIGABRT`:

```sh
journalctl -u volto --since -24h | grep -i watchdog
```

`SIGABRT` asks the kernel for a core dump. Whether a core file is written, and where, is the host's core-dump setting (`systemd-coredump`, `apport` or `kernel.core_pattern`), not the unit's. To change the interval, or to switch the watchdog off, use a drop-in, then `systemctl daemon-reload` and `systemctl restart volto`:

```ini
# /etc/systemd/system/volto.service.d/watchdog.conf
[Service]
# 0 switches the watchdog off; volto then sends no keep-alive.
WatchdogSec=0
```

## Reloading

`systemctl reload volto` sends SIGHUP. volto re-reads the configuration file and applies it to connections accepted from then on: a renewed certificate, a new or previous ECH key file, a changed user list, a raised or lowered `limits.max_connections`, changed transport parameters. A changed `log.level` applies to the whole process at once, since it decides only which lines are written. Established connections keep the configuration they were accepted with, because a tunnel's rules must not change mid-transfer and QUIC cannot renegotiate transport parameters.

A SIGHUP that arrives while volto is still starting is taken as a reload once the listener is bound. Only in the first milliseconds of the process, before the handler exists, does the signal end it; the shipped unit sets `RestartForceExitStatus=SIGHUP`, so systemd starts it again.

That matters when the change is meant to revoke access: a client that still holds an established connection keeps working on the old credentials, and keep-alives routinely hold one open across long idle periods. Use `systemctl restart volto` rather than `reload` when the old credentials must stop working. A restart closes those connections after the shutdown grace period (see [Graceful shutdown](#graceful-shutdown)) instead of leaving them running.

Some keys are startup-only: `server.listen`, `server.obfuscation_key`, `server.fec`, `limits.socket_recv_buffer` and `limits.socket_send_buffer`. A reload accepts a new value for one of them and applies the rest of the file, but the key itself needs a restart, and the reload warns saying so. `limits.max_connections` is reloadable for its cap on connections, but the size of the blocking thread pool and the reserved name-lookup slots that it sets are fixed at startup, and only a restart changes them ([`max_connections`](configuration.md#limits)).

A reload is all-or-nothing. Parsing, validation, certificate loading and ECH key loading all happen before anything is swapped in, so there is no state where a new certificate is paired with an old user list. If the file is broken, volto logs the error and **keeps running on the previous configuration**; it never exits. That property is the point: the process sending this signal is usually a renewal hook running unattended, and a typo must not become an outage.

## Graceful shutdown

SIGTERM stops the endpoint from accepting new connections, sends GOAWAY on the established ones and waits for their tunnels to finish, up to `server.shutdown_grace` (default 5 s). A tunnel has finished once the client has acknowledged the end of what the server sent on it, so closing a drained connection does not cut the last bytes of its last tunnel. The default is short on purpose: a client that keeps using a connection after GOAWAY instead of opening a new one, as Surge does, has every new request fail until the drain ends, so a long grace period trades a longer outage for every new request against finishing the transfers already in flight. Raise it if long transfers matter more to you than a few seconds of failed requests at each restart.

The tunnels get one grace period. After it, the endpoint gets `CLOSE_FLUSH_TIMEOUT` = 1 s to flush its CLOSE, and then a name lookup still running on the blocking pool gets `EXIT_SLACK` = 1 s more, because `getaddrinfo` cannot be cancelled. Past that the process exits with the lookup still running; nothing is left to read its answer. So the exit takes at most `shutdown_grace + CLOSE_FLUSH_TIMEOUT + EXIT_SLACK`, which is `shutdown_grace + 2` seconds at the shipped constants. Set systemd's `TimeoutStopSec` above that bound, not above the grace period alone: the shipped unit uses 45, which covers the 7 seconds the default grace of 5 can take. An hour is the most that can be configured, because a drain longer than that has outlived any service manager's patience and would only replace the graceful ending with a SIGKILL. At that ceiling the bound is 3602 seconds, so `TimeoutStopSec` has to be raised past 45 as well, or systemd sends SIGKILL mid-drain. `shutdown_grace = 0` closes every tunnel at once. Each connection still open when the grace period ends is closed then, and logged once, at INFO, on its `connection closed` line with `reason="grace_expired"`.

The GOAWAY carries an identifier, and it is a promise in both directions. Requests below it were already accepted and are still served during the drain, tunnel and all, even if the client only finishes sending them after the signal. Requests at or past it are rejected with `H3_REQUEST_REJECTED`, which tells the client they were not processed and may be retried on another connection.

Sending the GOAWAY is itself bounded by `limits.max_idle_timeout`, because a peer decides when a write to it completes: one that grants no flow-control window on the control stream would otherwise hold that connection's drain open for the whole grace period, and with it the process. A connection whose peer will not take the frame within that bound drains without one and is closed when its tunnels end, exactly as it would have been otherwise.

A SIGHUP that arrives once the drain has begun is refused and logged: the listener has been closed by then, and reopening it to accept handshakes that are seconds from being closed again would be worse than doing nothing. Reload before you stop, not during.

## File-descriptor budget

Each tunnel, TCP or UDP, costs one descriptor, and one client multiplexes many onto a single QUIC connection. The quota is per connection, so `max_targets_per_conn` and systemd's `LimitNOFILE` are two halves of one budget: the number the process has to have descriptors for is the **product**, plus `FD_HEADROOM` = 64 descriptors for the listening socket, stdio and the certificate a `SIGHUP` re-reads. A TCP tunnel that is still connecting may have more than one attempt in flight to the target's addresses; each attempt beyond the first holds a slot of the same quota, and none is started when the quota has no slot free, so the product still bounds the descriptors. With `max_connections = 0`, which removes the connection cap, the check counts one connection's quota. A QUIC stream holds no descriptor of its own. Not counted are the resolver sockets of lookups whose request has already given up: such a lookup keeps its socket to the nameserver open until `getaddrinfo` returns, and the lookup budget allows up to 384 of them at the defaults, so the process can need that many more:

```
limits.max_connections × limits.max_targets_per_conn + 64
```

The shipped defaults make that 256 × 256 + 64 = 65600, and the shipped unit sets `LimitNOFILE=131072`, so a stock install has room over. The drop-in below is for operators who raise either limit past that point: at `max_connections = 512` the number needed is 512 × 256 + 64 = 131136, past what the unit grants, and clients at their quotas can then consume every descriptor the process has, leaving none for the listening socket, for the certificate a `SIGHUP` re-reads, or for anything else. Fd exhaustion is not a crash here. A tunnel whose `socket()` fails is refused with a 500 and `Proxy-Status: volto; error=proxy_internal_error`, one request at a time, and the tunnels already running are untouched. It still affects every connection at once. That error type is what distinguishes it from an unreachable destination: it is RFC 9209's "internal error unrelated to the origin", so a burst of them in a client's logs points at this host's descriptor budget rather than at the targets, and it carries no `next-hop` because nothing was contacted. The same answer covers the other ways a host can run out, such as no kernel buffer or no ephemeral port left to bind.

volto compares that number against `RLIMIT_NOFILE` at startup and on every reload, and warns when it does not fit, which is worth heeding rather than silencing. Take the headroom in whichever direction suits the host: raise `LimitNOFILE`, or lower `limits.max_connections`, which is also the knob that bounds memory.

```ini
# /etc/systemd/system/volto.service.d/nofile.conf
[Service]
LimitNOFILE=262144
```

## UDP socket buffers

On a high-bandwidth path the kernel's UDP socket buffers are where packets are dropped first, and two different sysctls decide how big they are. Only one of them is a ceiling:

* `net.core.rmem_default` / `wmem_default` is what a socket gets when the application never asks, about 208 KiB on a stock Linux.
* `net.core.rmem_max` / `wmem_max` is the most an application may *request*. Raising it does nothing at all for a program that does not ask.

quinn never calls `setsockopt` itself, so volto asks. `limits.socket_recv_buffer` and `limits.socket_send_buffer` are requested when the socket is created, `DEFAULT_SOCKET_RECV_BUFFER` = 2 MiB and `DEFAULT_SOCKET_SEND_BUFFER` = 2 MiB by default, so on this server the ceiling is the sysctl that matters:

```sh
sudo sysctl -w net.core.rmem_max=4194304
sudo sysctl -w net.core.wmem_max=4194304
```

Sized so the default request fits with room to spare; put the same lines in `/etc/sysctl.d/` to survive a reboot. On macOS the ceiling is `kern.ipc.maxsockbuf`. A host either caps the request at its ceiling or fails it outright. Either way volto warns at startup, names the sysctl to raise, and comes up on the operating system's default, so a host that never had these touched says so in its own log rather than dropping packets quietly.

Two readings that look wrong and are not. Linux reports a granted buffer as double the size, because the accounting includes per-packet overhead, so a satisfied 2 MiB request shows as `rb 4194304` in `ss -uanpm`, and that same number is what the startup line prints as `so_rcvbuf`. And both keys take effect only when the socket is created: a reload does not rebind it, so changing them needs a restart. `0` hands the size back to the operating system.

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

**Check first that the logged address actually distinguishes clients.** Any NAT in the path rewrites it: behind a UDP relay every client appears with the relay's address, and a server behind carrier-grade NAT can see all inbound traffic rewritten to one gateway address. Verify by connecting yourself and comparing `remote=` against your own public address. If they do not match, or if every connection shares one address, banning by IP bans everyone. Then drop fail2ban and rely on the connection-level limit instead, or run the ban on the machine closest to the internet that still sees real client addresses.

That connection-level limit needs no configuration and is unaffected by topology: after `security.max_auth_failures` failures (default 5) the whole QUIC connection is closed, so an attacker pays for a full QUIC and TLS handshake every N guesses. What counts as one failure, and what clears the count, is under [`[security]`](configuration.md#security).

fail2ban reads only the lines that are written. A failure on a connection that has not authenticated draws on the budget [Logs](#logs) describes, so during a flood of handshakes most of those failures are counted in the summary line `log_id=q2piagmb` and not written one by one. A failure on a connection that has authenticated is always written.

## Building

Rust 1.100 or newer. `Cargo.lock` is committed, so build with the lockfile to get the dependency graph the releases are built from:

```sh
cargo build --release --locked      # target/release/volto
```

On Debian or Ubuntu that needs `build-essential`, `pkg-config`, `cmake` and `libclang-dev`. Compiling on the server itself is the simplest route. The dependency stack is pure Rust apart from AWS-LC, the C and C++ library behind the server's TLS (and, on musl, mimalloc). AWS-LC is the only TLS implementation in the binary; `cargo test` also compiles rustls, the TLS of the test clients, as [Testing](architecture.md#testing) describes. The static musl binaries are built with [`cross`](https://github.com/cross-rs/cross), whose images carry a musl C and C++ toolchain, cmake and libclang:

```sh
cross build --release --locked --target x86_64-unknown-linux-musl
```

A plain `cargo build --target x86_64-unknown-linux-musl` with Debian's `musl-tools` does not work: AWS-LC's libssl is C++, `musl-tools` has no musl C++ compiler, and bindgen, which generates the bindings at build time through libclang, finds no C headers for a musl target there. Go is not needed.

A musl build also compiles mimalloc with the same C compiler and uses it as the global allocator in place of musl's `malloc`. Every other target keeps the platform allocator. The comment above the `mimalloc` dependency in `Cargo.toml` says why.

The release workflow builds both targets this way and attaches the archives and `SHA256SUMS` to a draft of each tagged release. The maintainer adds `SHA256SUMS.sig`, the release key's signature over `SHA256SUMS`, before the release is published ([The release signature](#the-release-signature)).
