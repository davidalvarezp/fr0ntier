# Security model

## Privileges

- `fr0ntier serve` runs as **root**: it must manage nftables, routes, interfaces and system
  services. It contains no third-party code (Go standard library only).
- `fr0ntier dns` — the service exposed to every LAN client — runs as `fr0ntier-dns` with only
  `CAP_NET_BIND_SERVICE` and a strict systemd sandbox (read-only system, private
  devices, restricted address families, no new privileges, memory limit).
- dnsmasq drops privileges itself; OpenVPN runs as `nobody` after start; nginx workers run
  as `www-data` (the master process reads the certificates as root).

## Administrative access

- Per-interface allow-access controls which firewall services answer where.
- **Trusted hosts** restrict HTTPS/SSH to given networks, enforced twice: in nftables and
  in the API (loopback always allowed for the local CLI). New installations trust only
  the private networks (10/8, 172.16/12, 192.168/16, fc00::/7, fe80::/10) plus the
  address the script installer was run from over SSH.
- On the images the WAN port only answers ping: the web interface and SSH are closed
  there until you open them.
- The admin port can be moved (System → Settings → Administration).
- SSH: root logs in with keys only (`PermitRootLogin prohibit-password`), 4 attempts per
  connection, 30 s to log in, idle sessions closed after 10 minutes, no agent, X11 or
  environment forwarding.

## Authentication

- Passwords: PBKDF2-HMAC-SHA256 (150 000 iterations, 16-byte salt); policy: ≥ 10
  characters, three character classes; forced change for new/reset accounts.
- **TOTP** (RFC 6238) two-factor authentication.
- Lockout after *N* failures per user and per source IP (default 5 → 10 minutes).
- Sessions: random 256-bit IDs, cookies `HttpOnly; Secure; SameSite=Strict`, idle
  timeout, CSRF header on every state-changing request; WebSockets require same origin.
- API tokens are stored hashed (SHA-256), have a role and an optional expiry, and cannot
  exceed their owner's role.
- Roles: superadmin, admin, auditor (read-only).

## Remote users (OpenVPN)

- Authentication is decided by the daemon over the OpenVPN management interface: no auth
  scripts run inside the VPN process.
- Passwords: PBKDF2-HMAC-SHA256 (same parameters as administrators); minimum length is
  configurable. Hashes and authenticator keys are never returned by the API and are masked
  in diffs and CLI output (`ENC ******`).
- Second factor: TOTP (±30 s, single use — replayed codes are refused) or a random e-mail
  code (crypto/rand, constant-time comparison, three attempts, configurable lifetime).
- Lockout after *N* failures (password or code) per user; account expiry; group checks on
  every connection and renegotiation; sessions of disabled users are closed at commit.
- Personal certificates are bound to the user name (certificate CN must match) and revoked
  through the CRL when the user is disabled, deleted or leaves the allowed groups.
- SMTP credentials are only sent over TLS (STARTTLS or implicit TLS).

## Reverse proxy

- nginx listens only on the selected interfaces; unknown host names get no answer
  (`444` / TLS handshake rejected) and `server_tokens` is off.
- Every configuration is validated with `nginx -t` before it is applied.
- Optional source restrictions and basic authentication (salted SHA hashes) per host;
  TLS 1.2+ only, HSTS on by default.

## Web hardening

Strict Content-Security-Policy (no inline scripts, no third-party resources), HSTS,
`X-Frame-Options: DENY`, `nosniff`, no referrer, TLS 1.2+ with modern curves.

## Updates and release integrity

- Releases are built only by GitHub Actions from the public repository; bundles are
  reproducible tarballs (fixed owners, order and timestamps).
- `checksums.txt` lists the SHA-256 of every release file. Optionally it is signed with
  an **Ed25519** release key: the public key is built into fr0ntier, the private key is
  a GitHub Actions secret, and builds with a key refuse unsigned or foreign releases.
- The updater and the script installer download over HTTPS only, check the SHA-256 (and
  the signature when there is a key) and extract the bundle safely (no absolute paths,
  `..`, links or files outside the bundle). Without a release key, the integrity of a
  release rests on the GitHub account and HTTPS.
- An update runs in its own unit after saving a rollback copy (binary, installer and
  `/etc/fr0ntier`); if fr0ntier does not come back healthy with the new version the copy
  is restored automatically. Only super administrators can install, every action is
  audited.

## Operating system

- `unattended-upgrades` installs the Debian security updates every day (security
  archive only, never an automatic reboot; the Updates page shows when one is needed).
- The images contain no SSH host keys, no machine-id and a locked root account: they
  are created per machine at the first boot. The initial passwords are random and the
  web password must be changed at the first login.
- The images do not support UEFI **Secure Boot** (the boot loader is not signed by a key
  the firmware trusts): disable it, and protect the firmware settings with a password if
  the machine is physically exposed.
- Kernel hardening by sysctl (reverse path filtering, no source routing or redirects,
  SYN cookies, restricted `dmesg` and kernel pointers), journald size limits and a
  hardware watchdog.

## Change safety

Validation, native pre-checks, atomic writes, commit-confirmed with persistent
automatic rollback, fail-safe ruleset at boot, 10 versions, full audit trail.

## Secrets

WireGuard/IPsec/Wi-Fi secrets live in files readable only by root (WireGuard keys by
`systemd-network`); they are masked in diffs, previews and CLI output. Backups contain
secrets — store them safely.

## AGPL §13

The About page links to the source code, as required for network-accessible software
under the AGPL.
