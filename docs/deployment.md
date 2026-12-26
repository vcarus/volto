# Deployment

volto runs on a Linux host (`x86_64` or `aarch64`) under systemd. The automated first-install script requires `apt-get` and targets Debian and Ubuntu; on other distributions, follow the manual installation steps under [systemd](#systemd).

A standard Ubuntu 24.04 server image already provides every runtime and installer tool needed: `curl`, `tar`, `sha256sum`, `ssh-keygen`, `openssl` and systemd (`ufw` is used automatically when active). Compiling from source requires additional packages listed under [Building](#building).

## Installing

Two deployment scripts ship in `script/` and inside every release tarball: [`script/deploy.sh`](https://github.com/vcarus/volto/blob/main/script/deploy.sh) downloads, verifies, installs and updates releases, while [`script/install-selfsigned.sh`](https://github.com/vcarus/volto/blob/main/script/install-selfsigned.sh) performs first-time setup with a self-signed certificate.

### With deploy.sh

On a fresh Debian or Ubuntu host, run `deploy.sh` interactively so it prompts for each choice on `/dev/tty` and confirms before writing anything:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh |
  sudo bash -s -- --interactive
```

Pressing Enter at every prompt accepts the defaults (generating a random password and enabling the daily update timer). For unattended setups or `cloud-init`, pass the choices explicitly as flags:

```sh
curl -fsSL https://raw.githubusercontent.com/vcarus/volto/main/script/deploy.sh |
  sudo bash -s -- --enable-timer --sni volto.internal --username yourname \
    --ech-public-name public.example --require-ech --sni-gate --ml-dsa --obfuscation-key --fec --session-auth
```

| Flag | Default | Meaning |
|---|---|---|
| `--sni NAME` | `volto.internal` (or first DNS SAN on a kept certificate) | Certificate SAN and TLS SNI name; need not resolve in DNS. |
| `--port PORT` | `443` (or existing config port) | UDP port to bind. |
| `--username NAME` | `surge` | HTTP Basic proxy username. |
| `--password PASS` | generated | HTTP Basic proxy password; omit this flag so a 144-bit random password is generated. |
| `--ech-public-name NAME` | none | Generate an ECH key with this outer public name ([Encrypted Client Hello](#encrypted-client-hello)). |
| `--require-ech` | off | Set `[security].require_ech = true` ([Requiring ECH](#requiring-ech)); requires `--ech-public-name`. |
| `--sni-gate` | off | Set `[security].expected_sni` to the certificate name ([The SNI gate](configuration.md#the-sni-gate)). |
| `--ml-dsa` | off | Generate a secondary ML-DSA certificate chain for `bauta` ([A second chain for ML-DSA](#a-second-chain-for-ml-dsa)). |
| `--obfuscation-key` | off | Generate `[server].obfuscation_key` ([Obfuscation](configuration.md#obfuscation)) and print a matching `bauta.toml`. |
| `--fec` | off | Enable `[server].fec = true` ([Forward error correction](configuration.md#forward-error-correction)); requires `--obfuscation-key`. |
| `--session-auth` | off | Enable `[server].session_auth = true` ([`[server]`](configuration.md#server)) so `bauta` authenticates once per QUIC connection and receives RFC 9114 §4.4 statuses on failed TCP connects. |
| `--enable-timer` | off (`on` under `--interactive`) | Install `/usr/local/sbin/volto-deploy` and a daily systemd update timer. |
| `--interactive` | off | Prompt on `/dev/tty` for any option above not already set. |

The first five options can also be supplied via `SNI`, `PORT`, `USERNAME`, `PASSWORD` and `ECH_PUBLIC_NAME`, and the next six boolean flags via `REQUIRE_ECH`, `SNI_GATE`, `ML_DSA`, `OBFUSCATION_KEY`, `FEC` and `SESSION_AUTH` (`1` or `0`). `deploy.sh --help` lists all flags; if an older target `--tag` predates a passed installer flag, `deploy.sh` stops before installing.

At the end of the run, the installer prints the certificate SHA-256 fingerprint and expiry date, a ready-to-paste Surge `masque` policy line, a sing-box `http` outbound JSON block, and (when `--obfuscation-key` is active) a ready-to-save [`bauta` configuration file](bauta.md#the-configuration-file):

```
volto = masque, 203.0.113.10, 443, sni=volto.internal, server-cert-fingerprint-sha256=AA:BB:…:FF, username=yourname, password=…
```

- **Omit `--password` on the command line.** Command-line arguments appear in `/proc/<pid>/cmdline` and `sudo` logs. When omitted, the installer generates a 24-character (144-bit) password and prints secrets only when stdout is a terminal; to supply your own password safely, export `PASSWORD` from an interactive root shell (`sudo -i`, then `read -rs PASSWORD && export PASSWORD`).
- **Carry the SHA-256 fingerprint over a trusted channel.** It is the clients' sole trust anchor; never use `skip-cert-verify` ([Self-signed with fingerprint pinning](#self-signed-with-fingerprint-pinning)).
- **Open the UDP port** in host and cloud firewalls ([Firewall](#firewall)).

With `--enable-timer`, `volto-deploy` runs daily (`OnCalendar=daily` with up to 1 h randomized delay and `Persistent=true`), checks `journalctl -u volto-deploy.service`, and rolls back automatically if a new binary fails to start ([Updating](#updating)). Transient network or download failures exit with status 75 before touching the host and retry every 10 minutes (up to 6 attempts in 3 hours), while missing signatures (`404` on `SHA256SUMS.sig`) or unit verification errors fail immediately with status 1. Run `sudo volto-deploy` at any time for an immediate check; hosts that previously installed v2.5.0 or v2.6.0 on systemd 255 or older (`bad-setting` on `volto-deploy.service`) recover by running `sudo volto-deploy` twice.

### From a release tarball

Static musl archives for `x86_64` and `aarch64` are published on the [releases page](https://github.com/vcarus/volto/releases) as `volto-<version>-<arch>-unknown-linux-musl.tar.gz`, containing `volto`, `LICENSE`, `README.md`, `script/` and `docs/`:

```sh
version=2.9.2                  # whatever the releases page shows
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

`--verify-signature` validates `SHA256SUMS.sig` against the release key embedded in `deploy.sh` using `ssh-keygen` without requiring root or network access. `--ignore-missing` checks the downloaded architecture archive while skipping the other architecture listed in `SHA256SUMS`.

### From source

Compile the release binary as described under [Building](#building) and run the installer from the repository root (`--binary` defaults to `./target/release/volto`):

```sh
cargo build --release --locked
sudo script/install-selfsigned.sh
```

### What the installer does

`install-selfsigned.sh` creates the `volto` system user, generates a 10-year EC P-384 self-signed certificate, derives `/etc/volto/config.toml` from [`script/config.example.toml`](https://github.com/vcarus/volto/blob/main/script/config.example.toml), validates the candidate file with `volto --check-config`, installs the binary and systemd unit, opens the UDP port in `ufw` if active, and starts the service. `/etc/volto` is owned by `root:volto` (`0750`), with private keys and `config.toml` at `0640` and certificates at `0644`, so the unprivileged service user has read-only group access.

The installer rejects invalid host names, usernames containing `:` or exceeding 32 bytes ([`[auth]`](configuration.md#auth)), and usernames or passwords containing `"`, `\`, commas, whitespace or control characters so generated TOML and Surge lines need no escaping.

Re-running `install-selfsigned.sh` on a configured host is idempotent: it preserves `/etc/volto/config.toml`, existing keys and certificates, and the running service, printing manual commands for any first-install flags such as `--ech-public-name` or `--fec`. Two flags explicitly modify an existing installation:

- **`--force`**: regenerates the self-signed certificate without touching `config.toml`, reloads `volto` if active (or starts it if `failed` after exit status 78), and prints the new SHA-256 fingerprint that clients must pin.
- **`--replace-binary`**: validates the existing `config.toml` against the new binary, backs up the current binary and unit as `.prev`, restarts the service, and automatically restores `.prev` if the service fails to stay active.

#### The certificate name

When `--sni` (or `SNI`) is not specified, the installer selects the certificate and SNI host name in this order:

- **Gate intersection**: if an existing `config.toml` sets non-empty `expected_sni` containing valid host names, the installer picks the first DNS SAN on `/etc/volto/cert.pem` present in `expected_sni`, or else the first valid host name in `expected_sni`.
- **Existing certificate**: otherwise, if `/etc/volto/cert.pem` carries a valid DNS SAN, that name is reused even across `--force` regeneration.
- **Terminal prompt**: if an existing config or certificate yields no usable name, an interactive terminal prompts for one (stopping before any write in non-interactive mode unless neither cert nor config is being written).
- **First-install default**: `volto.internal` on a fresh host.

Before writing anything on a host with an existing non-empty `expected_sni`, the installer verifies that an explicit `--sni` or prompted name matches `expected_sni` (reading standard multi-line double-quoted TOML arrays) and warns in the final report if a kept certificate's SANs do not cover the chosen name.

## Firewall

volto listens on UDP only and opens no TCP port. Verify that host firewalls and cloud security groups allow inbound UDP on the configured port:

```sh
sudo ufw allow 443/udp       # only if ufw is installed and active
sudo ss -lunp | grep 443     # confirm volto is listening on UDP
```

On stock Ubuntu images `ufw` is installed but inactive until enabled; the installer checks `ufw status` under the `C` locale so non-English locales do not mask an active firewall.

## Clients

Every client authenticates on each CONNECT (TCP) or CONNECT-UDP (UDP) stream using HTTP Basic credentials. No server-side client-type toggle is needed unless enabling private `bauta` extensions.

**Post-quantum key exchange is mandatory.** volto accepts `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` and `ML-KEM-1024`, rejecting classical-only TLS handshakes with `handshake_failure` (`group=` on `connection established` logs the negotiated group). Clients speaking CONNECT-IP (sing-box `masque-client`, Xray `masque`) and TLS stacks lacking ML-KEM (such as macOS 15 `URLSession` / `NERelay`) cannot connect.

### Recommended setup

| Choice | Recommended | Reason |
|---|---|---|
| Key exchange | `X25519MLKEM768` | Recommended hybrid group in RFC 10024, offered first by Surge, sing-box and `bauta` with zero extra round trips. |
| Certificate key | EC P-384 with SHA-384 | Fits comfortably inside QUIC's ~3600-byte pre-validation 3x amplification budget, unlike large RSA chains. Surge 6.13.0 does not offer ML-DSA, so serve ML-DSA as a secondary chain for `bauta` ([A second chain for ML-DSA](#a-second-chain-for-ml-dsa)). |
| Trust | SHA-256 fingerprint pin or public CA | Pin self-signed certificates on private devices or use ACME DNS-01 when you own a domain ([Certificates](#certificates)). Never enable `skip-cert-verify`. |
| Encrypted Client Hello | Enabled with `require_ech = true` | Encrypts the inner SNI and drops probes lacking the private ECHConfigList ([Encrypted Client Hello](#encrypted-client-hello)). |
| Client versions | Surge for Mac 6.13.0+, sing-box 1.15.0+, `bauta` | Tested interop baseline for this release. |

### Surge

Use Surge's `masque` policy in `[Proxy]`:

```
volto = masque, 203.0.113.10, 443, sni=volto.internal, server-cert-fingerprint-sha256=AA:BB:…:FF, username=yourname, password=…
```

- **Address and port**: the server's IP and UDP port, or the relay's behind a [UDP relay](#running-behind-a-udp-relay).
- **`sni=` and `server-cert-verify-name=`**: `sni=` must match [`expected_sni`](configuration.md#security) when enabled; add `server-cert-verify-name=` with the certificate domain when dialling a relay IP against a public-CA certificate.
- **`server-cert-fingerprint-sha256=`**: pins a self-signed leaf certificate; omit when using a public CA.
- **`ech-config=`**: base64 ECHConfigList when ECH is configured ([Encrypted Client Hello](#encrypted-client-hello)).
- **Keep UDP/53 and UDP/123 open**: Surge's UDP relay test queries DNS over UDP/53 through the tunnel, and client devices sync time over UDP/123 ([`denied_ports`](configuration.md#security)).

### sing-box

sing-box 1.15.0 and newer connect via the `http` outbound with `"version": 3` (sing-box 1.14 and older lack HTTP/3 in `http` and cannot connect):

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

- **`"version": 3` and `"disable_version_fallback": true`**: required because volto has no TCP listener for HTTP/2 or HTTP/1.1 fallback. Do not use sing-box's `masque-client` endpoint (CONNECT-IP).
- **`tls.certificate_sha256`**: base64-encoded SHA-256 digest of the DER leaf certificate (`openssl x509 -in /etc/volto/cert.pem -outform der | openssl dgst -sha256 -binary | openssl enc -base64`). Omit this field when using a public-CA certificate so sing-box verifies the chain against `tls.server_name`; never set `"insecure": true`.
- **UDP datagrams**: work out of the box; target packets exceeding the negotiated QUIC datagram MTU are dropped rather than fragmented onto the stream ([The capsule stream](architecture.md#the-capsule-stream)).
- **Encrypted Client Hello**: pass the base64 output of `volto ech-config` inside a PEM block under `tls.ech`:

  ```json
  "ech": {
    "enabled": true,
    "config": ["-----BEGIN ECH CONFIGS-----", "AEX+DQBB…", "-----END ECH CONFIGS-----"]
  }
  ```

CI tests this outbound shape against a pinned sing-box release ([Testing](architecture.md#testing)).

### bauta

`bauta` is this repository's macOS companion client for Surge; see [bauta](bauta.md) for installation, configuration and operations.

## Certificates

volto loads a PEM certificate chain (`server.cert`, leaf first) and private key (`server.key`), issued either by a public CA or as a self-signed certificate pinned by fingerprint.

### ACME with DNS-01

Use ACME DNS-01 when you own a domain, especially behind a UDP relay where the domain's DNS record points at the relay IP and HTTP-01 or TLS-ALPN-01 cannot reach volto:

```sh
sudo apt install -y certbot python3-certbot-dns-cloudflare   # or your DNS provider's plugin
sudo certbot certonly \
  --dns-cloudflare --dns-cloudflare-credentials /root/.secrets/cloudflare.ini \
  --key-type ecdsa --elliptic-curve secp384r1 \
  -d example.com
```

Always request ECDSA (`--key-type ecdsa --elliptic-curve secp384r1`) rather than RSA so the server certificate flight stays within QUIC's 3x pre-validation amplification limit (RFC 9000 §8.1). Because `/etc/letsencrypt/live/` is root-only, install a deploy hook that copies renewed files into `/etc/volto` with group `volto` permissions and reloads the service:

```sh
sudo tee /etc/letsencrypt/renewal-hooks/deploy/volto.sh >/dev/null <<'EOF'
#!/bin/sh
set -e
install -o root -g volto -m 0644 /etc/letsencrypt/live/example.com/fullchain.pem /etc/volto/fullchain.pem
install -o root -g volto -m 0640 /etc/letsencrypt/live/example.com/privkey.pem   /etc/volto/privkey.pem
systemctl reload volto
EOF
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/volto.sh
sudo /etc/letsencrypt/renewal-hooks/deploy/volto.sh
```

### Self-signed with fingerprint pinning

For personal devices without a public domain, pin a self-signed EC P-384 leaf certificate by its SHA-256 fingerprint. `install-selfsigned.sh` generates this automatically, or create it manually:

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

openssl x509 -in /etc/volto/cert.pem -noout -fingerprint -sha256
openssl x509 -in /etc/volto/cert.pem -noout -enddate
```

Include `subjectAltName` even for fictional internal names because TLS clients ignore `CN`. Keep five operational rules in mind when pinning:

- **Transfer the fingerprint over a trusted channel**, because an attacker who substitutes their own fingerprint defeats pinning completely.
- **Keep `/etc/volto/key.pem` on the server alone**, never in chat logs or unencrypted backups.
- **Rotate manually on compromise** (`install-selfsigned.sh --force`) and update every client pin, as self-signed certificates have no revocation mechanism.
- **Calendar the expiry date**, since pinning clients skip validity checks until a stack update or re-enrollment surfaces expiration.
- **Never substitute `skip-cert-verify`**, which exposes every request's HTTP Basic credentials to an active man-in-the-middle on first use.

### A second chain for ML-DSA

`server.ml_dsa_cert` and `server.ml_dsa_key` configure an optional post-quantum ML-DSA certificate chain alongside `server.cert`. Clients offering classical signature algorithms (Surge, sing-box) continue receiving `server.cert` unchanged; only a client offering ML-DSA exclusively (`bauta` with `server.ml_dsa_certificate_sha256`) receives the ML-DSA chain.

Generate a 10-year self-signed ML-DSA pair using volto's built-in AWS-LC generator (`--algorithm` accepts `ml-dsa-87` by default, `ml-dsa-65` or `ml-dsa-44`, and `--days` sets validity length from the default `3650`; `--ml-dsa` runs this automatically on first install):

```sh
sudo volto ml-dsa-keygen --name volto.internal \
  --cert /etc/volto/ml-dsa-cert.pem --key /etc/volto/ml-dsa-key.pem
```

On lossy paths, `--algorithm ml-dsa-44` shrinks the server's handshake flight from twelve datagrams to seven (and `bauta`'s padded ClientHello from four datagrams to three when `bauta` sets `server.ml_dsa_algorithm = "ml-dsa-44"`). Run as root inside `/etc/volto`, `ml-dsa-keygen` sets `root:volto` (`0640` key, `0644` certificate), refuses to overwrite existing files, and prints the SHA-256 fingerprint on stdout and expiry date on stderr (re-readable anytime via `openssl x509 -in /etc/volto/ml-dsa-cert.pem -noout -fingerprint -sha256 -enddate`).

Uncomment `ml_dsa_cert` and `ml_dsa_key` under `[server]` and run `systemctl reload volto`; `configuration reloaded` confirms `ml_dsa_cert=/etc/volto/ml-dsa-cert.pem` (or `ml_dsa_cert=-` when removed).

## Encrypted Client Hello

With `server.ech_key` configured, clients holding the server's ECHConfigList encrypt their inner ClientHello (including the real SNI), exposing only the ECH key's outer public name on the wire.

On a fresh install, pass `--ech-public-name public.example` to `deploy.sh` or `install-selfsigned.sh` to generate `/etc/volto/ech.pem`, wire `ech_key` into `config.toml`, and print `ech-config=` in the client outputs. On an existing host, generate the key directly on the server and reload:

```sh
sudo volto ech-keygen --public-name public.example --out /etc/volto/ech.pem
sudo chgrp volto /etc/volto/ech.pem
sudo chmod 0640 /etc/volto/ech.pem
```

`ech-keygen` prints the base64 ECHConfigList (`volto ech-config /etc/volto/ech.pem` prints it again later, and `volto ech-config --details /etc/volto/ech.pem` also writes decoded `config_id`, `kem`, `public_name`, and `max_name_length` to stderr). Set `ech_key = "/etc/volto/ech.pem"` under `[server]` and run `systemctl reload volto`; the reload log reports `ech=true`, `ech_config_id` and `ech_public_name`.

Choose an unremarkable `public_name` unrelated to the server, keep it **out** of `[security].expected_sni` (which checks only the decrypted inner SNI; see [Encrypted Client Hello](configuration.md#encrypted-client-hello)), and treat the ECHConfigList as a secret credential. In Surge, add `ech-config=AEX+DQBB…` to the `masque` policy line; in sing-box, populate `tls.ech.config` ([sing-box](#sing-box)).

### Rotating the ECH key

`[server].ech_previous_key` lets you rotate ECH keys on the server before updating clients so zero connections drop during migration:

1. Generate a replacement key with `--replaces` pointing at the active key so `ech-keygen` assigns a distinct `config_id` while preserving `public_name` and `maximum_name_length` (avoid changing `--public-name` mid-rotation so observers do not see two outer names):

   ```sh
   sudo volto ech-keygen --replaces /etc/volto/ech.pem --out /etc/volto/ech-new.pem
   sudo chgrp volto /etc/volto/ech-new.pem
   sudo chmod 0640 /etc/volto/ech-new.pem
   ```

2. Point `ech_key` at `/etc/volto/ech-new.pem` and `ech_previous_key` at `/etc/volto/ech.pem`, then run `systemctl reload volto` and verify both `ech_config_id` and `ech_previous_config_id` in the journal.
3. Distribute the new base64 ECHConfigList (`volto ech-config /etc/volto/ech-new.pem`) to every client while old clients continue connecting under `ech_previous_key`.
4. Once all clients use the new list (`TLS handshake complete` at `debug` logs each handshake's `ech_config_id`), remove `ech_previous_key` and reload (`ech_previous_config_id=-`). Handshakes using the retired list are silently dropped from that point on.

### Requiring ECH

Setting `[security].require_ech = true` silently drops every ClientHello without an ECH extension so the UDP port appears closed to anyone lacking the ECHConfigList. Enable it in two steps on an existing server (or from the start with `--ech-public-name ... --require-ech`):

1. Configure every client with `ech-config` and watch `connection established` lines until every active client logs `ech=true` and none log `ech=false`.
2. Set `require_ech = true` under `[security]` and run `systemctl reload volto` (`require_ech=true` appears in `configuration reloaded`).

Clients without `ech-config` will time out silently without an error message. `require_ech = true` without `server.ech_key` is rejected at startup, by `--check-config`, and on reload.

## Running behind a UDP relay

volto sits behind a plain layer-4 UDP forwarder (DNAT) with zero special server settings because TLS terminates exclusively on volto and the relay holds no keys:

- **Keep relay UDP conntrack timeouts above `keep_alive_interval`.** Linux `nf_conntrack_udp_timeout` defaults to 30 s and volto sends keep-alives every 20 s; if your relay expires UDP mappings faster, lower `keep_alive_interval` well below the relay timeout and lower `max_idle_timeout` proportionally (`keep_alive_interval` must stay strictly below `max_idle_timeout / 2`).
- **Use ACME DNS-01** for public-CA certificates when DNS points at the relay ([ACME with DNS-01](#acme-with-dns-01)).
- **Dial the relay IP while verifying the certificate domain**: set the relay IP as the server address alongside `sni=example.com, server-cert-verify-name=example.com` in Surge (or `server` + `tls.server_name` in sing-box).

Note two operational consequences of L4 UDP forwarding: every client arrives from the relay's source IP so server-side per-IP `fail2ban` cannot distinguish clients ([fail2ban](#fail2ban)), and volto's own-address filter does not know the relay's external IP because no local interface binds it ([`[security]`](configuration.md#security)).

## Updating

`volto-deploy` (installed by `deploy.sh --enable-timer` and locked via `/run/volto-deploy.lock`) resolves the latest release or `--tag vX.Y.Z`, verifies its signature and SHA-256 digest, and converges the host:

- **Fresh host** (`/etc/volto/config.toml` absent): runs the bundled `install-selfsigned.sh` ([Installing](#installing)).
- **Version change** (or `--force --tag vX.Y.Z`): validates the host's `/etc/volto/config.toml` with the new binary first ([Before the swap](#before-the-swap)), saves `/usr/local/bin/volto.prev` and `/etc/systemd/system/volto.service.prev`, installs the new binary and unit, and restarts `volto`. If the restart fails, `READY=1` times out, the service dies within the post-start check, or the script is interrupted by a signal, `volto-deploy` automatically restores both `.prev` files, reloads systemd and restarts the previous version.
- **Already on target version**: exits cleanly without restarting (`--dry-run --tag vX.Y.Z` previews the decision without changing anything).

To regenerate `/etc/volto/config.toml` from scratch while keeping the existing certificate and SHA-256 fingerprint, delete `/etc/volto/config.toml` and re-run the installer from a terminal (or with `PASSWORD` exported).

### The release signature

Every release since v1.4.0 ships `SHA256SUMS.sig`, signed offline by the maintainer's release key after verifying GitHub Actions build provenance attestations (`Cargo.lock` checksums, pinned commit-SHA actions, digest-pinned `cross` binary and images, and zero restored Actions caches). `deploy.sh` embeds the public key in `RELEASE_SIGNER` and verifies `SHA256SUMS.sig` via `ssh-keygen -Y verify` before parsing `SHA256SUMS` strictly line by line.

Release-key rotations span two releases via `RELEASE_SIGNER_NEXT`: the transition release is signed by the old key while advertising the new key in `RELEASE_SIGNER_NEXT`, and the next release switches to the new key (for example, v2.0.1 bridged the Ed25519 key of v1.4.0..v2.0.1 to the ECDSA P-384 key used from v2.1.0 onward). Rolling back across a key rotation requires piping that older tag's `deploy.sh` with `--tag` (and `--allow-unsigned --tag` only for pre-v1.4.0 unsigned releases, which never overwrite `/usr/local/sbin/volto-deploy`).

The initial `curl | sudo bash` bootstrap trusts GitHub to deliver `deploy.sh`; every subsequent update verifies releases against the root-owned key already installed in `/usr/local/sbin/volto-deploy`.

### Before the swap

Before replacing a binary on an update or rollback, `deploy.sh` tests the candidate binary against the host's live configuration using the service unit's `RUST_LOG` environment ([Logs](#logs)):

```sh
volto --check-config --config /etc/volto/config.toml
```

If `--check-config` fails, `deploy.sh` aborts before touching the running service and prints the candidate binary's exact file, line and column error. Candidate binaries too old to list `--check-config` in `--help` skip the pre-check, while binaries for the wrong CPU architecture fail immediately before any swap.

### Rolling back

Pin an older release with `--tag` and disable the daily update timer so the next timer tick does not upgrade the host back to `latest` (`volto-deploy` without `--tag` also refuses to downgrade if GitHub's `latest` pointer ever moves backwards):

```sh
sudo systemctl disable --now volto-deploy.timer
sudo volto-deploy --tag v2.8.0
```

Keep two rollback rules in mind:

- **Comment out newer config keys first.** `deploy.sh` never edits `/etc/volto/config.toml`, and `volto` rejects unknown TOML keys by refusing the entire file; check [Version compatibility](configuration.md#version-compatibility) (and let `--check-config` catch incompatible keys before the swap).
- **Roll back the unit file alongside the binary.** `volto-deploy` swaps both together; if restoring manually from `.prev` backups, restore both files and reload systemd before restarting:

```sh
sudo install -m 0755 /usr/local/bin/volto.prev /usr/local/bin/volto
sudo install -m 0644 /etc/systemd/system/volto.service.prev /etc/systemd/system/volto.service
sudo systemctl daemon-reload
sudo systemctl restart volto
```

## systemd

The shipped unit is [`script/masque.service`](https://github.com/vcarus/volto/blob/main/script/masque.service). For manual installation without `install-selfsigned.sh`:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin volto
sudo install -m 0755 target/release/volto /usr/local/bin/volto
sudo install -d -o root -g volto -m 0750 /etc/volto
sudo install -o root -g volto -m 0640 script/config.example.toml /etc/volto/config.toml
sudo install -m 0644 script/masque.service /etc/systemd/system/volto.service
sudo systemctl daemon-reload
sudo systemctl enable volto
```

Notice `enable` is run **without** `--now`. Edit `/etc/volto/config.toml` first to set `cert`, `key` and a strong password in `[auth].users` (the example file ships a public placeholder password, and an empty `users` list creates an open proxy). Verify that `/etc/volto/config.toml` and all private key files (`key`, `ml_dsa_key`, `ech_key`, `ech_previous_key`) have no world-read or world-write bits (`chmod o= <file>`; `0640` under `root:volto` is expected and triggers no startup warning).

Once `/etc/volto/config.toml` is ready, start the service:

```sh
sudo systemctl start volto
```

The unit runs under the dedicated `volto` user and group rather than `DynamicUser=yes` so `SIGHUP` reloads can re-read `root:volto` files in `/etc/volto`. `AmbientCapabilities=CAP_NET_BIND_SERVICE` allows binding UDP/443 unprivileged alongside `ProtectSystem=strict`, `UMask=0077`, `ProcSubset=pid`, no new privileges, and a `@system-service` seccomp filter excluding `@resources`, `@privileged` and `@keyring`.

Under `Type=notify`, volto sends `READY=1` to `NOTIFY_SOCKET` as soon as the UDP socket binds, and systemd aborts any start that has not reported ready within `TimeoutStartSec=15`. If `NOTIFY_SOCKET` is set but unusable, volto logs one warning (`log_id=wkj009dk`, `log_id=h6ro04gv` or `log_id=kyd7134y`, retrying a full boot socket queue for up to 5 s before `log_id=kyd7134y`) and continues serving.

An unrecoverable UDP socket receive error logs `log_id=9lq1eh39` at `err` and exits with status 1 so `Restart=on-failure` restarts the process, whereas panics inside per-connection congestion, HTTP/3 or TLS handshake callbacks isolate and close only the affected connection or handshake; see [Panic boundaries](architecture.md#panic-boundaries) for the full `log_id` catalog.

Startup failures use two distinct exit codes so systemd restarts transient faults without looping on broken configuration files:

| Startup failure cause | Exit status | systemd action |
|---|---|---|
| Configuration, certificate, key mismatch or ECH file rejected twice in a row, 2 s apart | `78` (`EX_CONFIG`) | Stops without restarting (`RestartPreventExitStatus=78` marks the unit `failed`; run `systemctl restart volto` after fixing the file) |
| File rejected once during an in-flight renewal write and valid 2 s later, missing file/mount, or unavailable bind address | `1` | Restarts automatically after `RestartSec=5s` |

### Logs

Adjust log verbosity live without dropping connections by editing `[log].level` in `/etc/volto/config.toml` and running `systemctl reload volto` (see [`[log]`](configuration.md#log) and [Lines for an investigation](configuration.md#lines-for-an-investigation)). Setting `RUST_LOG` in a systemd drop-in overrides `log.level` for the lifetime of the process until the next restart (and is validated by `volto-deploy` before updates):

```ini
# /etc/systemd/system/volto.service.d/debug.conf
[Service]
Environment=RUST_LOG=volto=debug,quinn=info
```

When running under systemd (`JOURNAL_STREAM` set), volto prefixes stdout and stderr lines with kernel syslog priorities so `journalctl -p` filters by severity, and every `info` or higher event carries a stable 8-character `log_id` for alerting and runbook queries:

```sh
journalctl -u volto -p warning --since -24h
journalctl -u volto --since -24h | grep log_id=9pds6tk6
```

To prevent handshake floods from exhausting journald's per-service rate limit, the five log lines an unauthenticated connection can emit (`log_id=7l4svyo3`, `log_id=3gmzhaq7`, `log_id=4fmkbtxl`, `log_id=8ro19wv6` and `log_id=9pds6tk6`) share a process-wide token bucket of 50 lines/s with a burst of 300 (authenticated connections and `err` lines are never throttled). Whenever lines are withheld, the server emits at most one summary every 10 s at `warning` (`log_id=q2piagmb`) reporting `withheld=` and the per-event `withheld_<id>=` counts:

```sh
journalctl -u volto --since -24h | grep log_id=q2piagmb
```

Individual pre-handshake drops and failed QUIC handshakes log only at `debug`. Every 60 s, when at least one refusal occurred, volto writes one summary at `info` (`log_id=m4r8k2p9`) with `total=` and the per-class delta counts (`mask_time`, `mask_other`, `gate_ech_required`, `gate_ech_failed`, `gate_sni`, `gate_replay`, `gate_other`, `full_refused`, `handshake_failed`, `handshake_peer`, `handshake_crypto`, `handshake_other`, `handshake_timeout`). `handshake_failed` is the sum of the three mutually exclusive handshake failure sub-counters: `handshake_peer` (peer-sent `CONNECTION_CLOSE` without a TLS alert, such as a client aborting a staggered handshake attempt), `handshake_crypto` (TLS cryptographic alert in the RFC 9000 `CRYPTO_ERROR` range `0x0100..=0x01ff`, raised locally or received from the peer), and `handshake_other` (all remaining transport or local errors); `total` counts each failure once without double-counting `handshake_failed`.

Send `SIGUSR1` (`systemctl kill -s USR1 volto`) to inspect live endpoint state without disturbing tunnels; volto writes one snapshot at `info` (`log_id=p6n3v8t4`, rate-limited to 1/s) carrying `open_connections`, `living_slots`, `closing_slots`, `unauthenticated_charge`, `fec_flows` (`fec_active_senders` and `fec_active_receivers`), and cumulative refusal totals since startup (including `refused_handshake_failed` alongside its `refused_handshake_peer`, `refused_handshake_crypto` and `refused_handshake_other` breakdown):

```sh
journalctl -u volto --since -1m | grep log_id=p6n3v8t4
```

For a redacted configuration, static X.509/key-pair and ECH preflight summary, derived-budget breakdown, and host limit snapshot, run `volto --diagnostics --config /etc/volto/config.toml` ([Collecting a support bundle](configuration.md#collecting-a-support-bundle)). On Linux, `[file descriptors]` compares a running service's soft `Max open files` limit against `budgets.fd_budget`, and `[udp socket buffers]` compares `net.core.{rmem,wmem}_max` against `limits.socket_{recv,send}_buffer`.

### The watchdog

`script/masque.service` sets `WatchdogSec=60`. volto sends `WATCHDOG=1` from its accept-loop future every 30 s after acquiring the QUIC endpoint lock for one poll, so a wedged accept thread, worker pool or endpoint driver stops heartbeats and triggers `SIGABRT` plus `Restart=on-failure` within 30 to 60 s (partial stalls such as slow DNS threads or a single connection task intentionally do not trip a process-wide restart). A 60 s window avoids false restarts on brief host stalls while matching Surge's 30 s QUIC idle timeout (RFC 9000 §10.1):

```sh
journalctl -u volto --since -24h | grep -i watchdog
```

Override or disable the watchdog with a systemd drop-in followed by `systemctl daemon-reload && systemctl restart volto`:

```ini
# /etc/systemd/system/volto.service.d/watchdog.conf
[Service]
WatchdogSec=0
```

## Reloading

`systemctl reload volto` sends `SIGHUP`, atomically re-parsing and validating `/etc/volto/config.toml`, certificates and ECH keys before swapping them in (`RestartForceExitStatus=SIGHUP` protects the brief startup window before the signal handler is installed). If any file is invalid, volto logs the error and keeps running on the previous configuration untouched.

Reloaded certificates, credentials, security rules and QUIC transport parameters apply to **newly accepted connections**, while `log.level` updates immediately process-wide. Because existing QUIC connections keep the credentials and policy they authenticated under across keep-alives, run `systemctl restart volto` rather than `reload` whenever revoking a user credential or tightening `[security]` rules immediately.

Five keys are bound at startup and require a restart to change: `server.listen`, `server.obfuscation_key`, `server.fec`, `limits.socket_recv_buffer` and `limits.socket_send_buffer` (and raising `limits.max_connections` on reload updates the connection cap immediately while keeping the startup blocking-pool thread count).

## Graceful shutdown

`SIGTERM` closes the listener to new Initial packets, sends HTTP/3 `GOAWAY` on established connections (bounded by `limits.max_idle_timeout`), and lets in-flight tunnels finish and be acknowledged for up to `server.shutdown_grace` (default `5` s, range `0..3600`). Requests below the `GOAWAY` stream ID finish normally while requests at or above it receive `H3_REQUEST_REJECTED` for clean retry on a new connection; connections still open when grace expires close with `reason="grace_expired"`. Keep `shutdown_grace` short for Surge clients, which continue sending new requests onto a connection after `GOAWAY` until it closes.

After `shutdown_grace`, the endpoint takes at most `CLOSE_FLUSH_TIMEOUT` = 1 s to flush `CONNECTION_CLOSE` frames and `EXIT_SLACK` = 1 s for uncancellable `getaddrinfo` worker threads, bounding total exit time at `shutdown_grace + 2` seconds. Set systemd's `TimeoutStopSec` above that bound, not above the grace period alone: the shipped unit uses 45, which covers the 7 seconds the default grace of 5 can take. `SIGHUP` reloads arriving during shutdown drain are ignored.

## File-descriptor budget

Every active TCP or UDP tunnel (plus up to three extra concurrent Happy Eyeballs dial attempts per connecting TCP request) consumes one file descriptor within the connection's quota, alongside `FD_HEADROOM` = 64 descriptors reserved for the UDP listener, stdio and reload file reads:

```
limits.max_connections × limits.max_targets_per_conn + 64
```

At the defaults (`256 × 256 + 64 = 65600`), the shipped unit's `LimitNOFILE=131072` leaves comfortable headroom, including up to 384 lingering `getaddrinfo` resolver sockets from timed-out lookups. volto checks this formula against `RLIMIT_NOFILE` at startup and on every reload, warning if the limit is too small; when descriptors or ephemeral ports run out at runtime, individual new tunnels return `500` (`Proxy-Status: volto; error=proxy_internal_error`) without crashing existing tunnels.

If you raise `max_connections` or `max_targets_per_conn` past `131072`, raise `LimitNOFILE` with a drop-in:

```ini
# /etc/systemd/system/volto.service.d/nofile.conf
[Service]
LimitNOFILE=262144
```

## UDP socket buffers

Linux assigns `net.core.rmem_default` / `wmem_default` (~208 KiB) unless an application explicitly calls `setsockopt`, and caps explicit requests at `net.core.rmem_max` / `wmem_max` (`kern.ipc.maxsockbuf` on macOS). volto requests `DEFAULT_SOCKET_RECV_BUFFER` = 2 MiB and `DEFAULT_SOCKET_SEND_BUFFER` = 2 MiB at startup via `limits.socket_recv_buffer` and `limits.socket_send_buffer`, logging a startup warning if the kernel clamps either buffer.

Raise the host ceilings (and persist them under `/etc/sysctl.d/`) so 2 MiB requests succeed in full:

```sh
sudo sysctl -w net.core.rmem_max=4194304
sudo sysctl -w net.core.wmem_max=4194304
```

Linux doubles granted socket buffer sizes in kernel accounting, so a satisfied 2 MiB request reports `so_rcvbuf=4194304` at startup and `rb 4194304` in `ss -uanpm`. Changing either buffer setting requires a service restart.

## fail2ban

Failed credential checks emit a `WARN` line naming `remote=<ip>:<port>`:

```
WARN ... authentication failed ... remote=203.0.113.7:5678 username="user1" reason="credentials rejected"
```

Create `/etc/fail2ban/filter.d/volto.conf`:

```ini
[Definition]
failregex = ^.*authentication failed.*remote=<HOST>:\d+.*$
ignoreregex =
```

And `/etc/fail2ban/jail.d/volto.conf` (banning **UDP**, not TCP):

```ini
[volto]
enabled  = true
backend  = systemd
journalmatch = _SYSTEMD_UNIT=volto.service
filter   = volto
maxretry = 10
findtime = 10m
bantime  = 1h
action   = iptables[name=volto, port=443, protocol=udp]
```

**Verify that `remote=` reflects real client IPs before enabling `fail2ban`.** Behind an L4 UDP relay or carrier-grade NAT, every client shares one source address and an IP ban locks out everyone; rely instead on `[security].max_auth_failures` (default `5`, forcing a fresh post-quantum QUIC/TLS handshake every five bad guesses regardless of topology) or run `fail2ban` on the outermost edge host. Note that unauthenticated handshake floods may also be rate-limited into `log_id=q2piagmb` summaries ([Logs](#logs)).

## Building

Rust 1.101 or newer. Build against the committed `Cargo.lock` so dependencies match release builds:

```sh
cargo build --release --locked      # target/release/volto
```

Debian and Ubuntu builds require `build-essential`, `pkg-config`, `cmake` and `libclang-dev` to compile AWS-LC's C/C++ `libssl` and generate bindings (`rustls` is compiled only as a dev-dependency under `cargo test`; see [Testing](architecture.md#testing)).

Static Linux musl binaries (which also compile `mimalloc` in place of musl's default allocator) are built with [`cross`](https://github.com/cross-rs/cross) rather than `musl-tools` because AWS-LC requires a musl C++ toolchain and target headers for `bindgen`:

```sh
cross build --release --locked --target x86_64-unknown-linux-musl
```

Tagged releases build `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` via `cross`, attach provenance attestations and `SHA256SUMS` to a draft release, and publish only after `SHA256SUMS.sig` is attached ([The release signature](#the-release-signature)).
