# Security Policy

fr0ntier is a security product: vulnerabilities are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Send an e-mail to
**mail@davidalvarezp.com** with:

- affected version (`fr0ntier version`) and hardware,
- a description of the issue and its impact,
- steps or a proof of concept to reproduce it.

You will receive an acknowledgement within 7 days. A fix and an advisory are
published once a patched release is available; reporters are credited unless
they prefer otherwise.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | ✅ |
| 0.1.x (beta, as Vixia) | ❌ upgrade to 1.0 |

## Hardening notes

- The management daemon runs as root because it manages nftables, routing and
  system services; the DNS server runs as the unprivileged `fr0ntier-dns` user.
- Administrative access is controlled per interface (allow-access) and can be
  restricted to trusted networks (enforced both in nftables and in the API).
- Passwords are stored as PBKDF2-SHA256 hashes; sessions use HttpOnly, Secure,
  SameSite=Strict cookies plus a CSRF token; TOTP two-factor authentication is supported
  for administrators and TOTP or e-mail codes for VPN users.
- Keep the system updated: `apt-get upgrade` for the OS and `git pull && ./install.sh --upgrade` for fr0ntier.
