# FAQ

**Is fr0ntier a Linux distribution?**
No. It installs on top of standard Debian 13 and keeps it a normal Debian system you
can update with `apt`.

**Why Go and Bash only?**
A single static binary with no third-party dependencies is easy to audit, cross-compile
and ship to both editions (ARM and x64) from the same code. Bash handles installation glue.

**Why not apply changes immediately like FortiGate?**
Remote firewalls on small boards are often managed over the very link you are changing.
A candidate + commit-confirmed model makes mistakes reversible by design.

**Does it work without a Raspberry Pi?**
Yes. The **x64 edition** runs on any 64-bit x86 PC, mini-PC, server or virtual
machine with Debian 13, and the **ARM edition** on any arm64 board or server. Both are
built from the same source and have the same features.

**ARM or x64: which one should I download?**
You don't have to choose: `install.sh` detects the architecture and downloads the
right release. For a manual download, `uname -m` prints `aarch64` (ARM edition) or
`x86_64` (x64 edition).

**Is 32-bit supported?**
No. Use a 64-bit image (arm64 or amd64).

**Can I use the Pi on-board Wi-Fi as LAN?**
Yes (preset `wifi-lan`), with modest performance and client count. A dedicated AP is
better for busy networks.

**Does the DNS filter replace Pi-hole / AdGuard Home?**
For most homes and small offices, yes: blocklists, allow/deny lists, regex, per-client
bypass, query log and statistics are built in.

**Is there an IDS/IPS?**
Not in this beta. The focus is a light, solid core; see the [roadmap](development/roadmap.md).

**Can companies use it?**
Yes — the AGPL allows any use. If you modify fr0ntier and provide it to users over a
network you must offer them the modified source code, and every copy must keep the
`fr0ntier | By dap` attribution (see [License](about/license.md)).

## Which VPN client do my users need?

The standard **OpenVPN** clients: OpenVPN Connect (Windows, macOS, iOS, Android),
OpenVPN GUI / Tunnelblick, or OpenVPN / NetworkManager on Linux. Any **TOTP authenticator app**
works for two-factor authentication (Google or Microsoft Authenticator, Aegis, 2FAS,
1Password, Bitwarden…). No proprietary client or token is needed.

## Can I publish internal websites without opening ports for each one?

Yes: the [reverse proxy](features/reverse-proxy.md) publishes any number of internal web
applications on ports 80/443 by host name, with automatic Let's Encrypt certificates.
