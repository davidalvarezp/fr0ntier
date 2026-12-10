# Troubleshooting & recovery

## I committed something and lost access

If commit-confirmed was on, **wait**: the previous version is restored automatically
when the timer expires (default 5 minutes), even across a reboot.

## Locked out without commit-confirmed

From the console (HDMI/serial) or SSH:

```bash
sudo fr0ntier console          # rescue menu
```

The menu shows the status and offers: interfaces, CLI, **reset an administrator
password**, **confirm a pending commit**, **roll back to a previous version**, **factory
configuration**, restart services, reboot and shell. Equivalent commands:

```bash
sudo fr0ntier passwd admin
sudo fr0ntier cli execute revision list
sudo fr0ntier cli execute rollback-now 7
```

## The web UI does not answer

```bash
systemctl status fr0ntier
journalctl -u fr0ntier -n 100
ss -tlnp | grep 8443
sudo fr0ntier cli get system interface
```

Check that `https` is in the administrative access of the interface you connect to and
that your address is inside *trusted hosts*.

## The firewall did not load at boot

`systemctl status fr0ntier-firewall` — if the committed ruleset was invalid, the fail-safe
ruleset is active (administration from private networks only, no forwarding). Fix the
configuration and commit again.

## No Internet for LAN clients

1. `diagnose firewall policy-lookup <client> 1.1.1.1 tcp 443` — which rule matches?
2. `get router info routing-table all` — is there a default route?
3. `diagnose sniffer packet port1 'host 1.1.1.1' 20` — do packets leave?
4. Policy NAT enabled, or an SNAT rule for the WAN?

## DNS problems

```text
diagnose dns stats
diagnose dns lookup example.com
diagnose dns check ads.example.com
```

`journalctl -u fr0ntier-dns`. If upstreams are unhealthy, try plain `9.9.9.9` to rule out
DoT/DoH being blocked upstream.

## VPN users cannot log in

- **VPN → Remote Sessions** and **Monitoring → Events** (stream `vpn`) show every attempt
  with its reason: `wrong password`, `wrong authenticator code`, `account locked`,
  `not a member of the allowed groups`, `account expired`, `certificate does not belong to
  the user`…
- `get user status` in the CLI shows locked accounts; unlock with
  `execute user unlock <name>` or the unlock button in the user list.
- Authenticator codes depend on the clock: check that the firewall (System → Settings, NTP)
  and the phone have the correct time.
- E-mail codes: test the server with **System → E-mail Server → Send test e-mail**; the
  error is shown as returned by the SMTP server.
- Profiles are personal on *certificate + password* servers: a user must import their own
  `.ovpn` file. After changing the authentication mode of a server, send new profiles.
- `diagnose debug service fr0ntier-openvpn@ovpn1` and `diagnose debug log` show the
  OpenVPN and daemon logs.

## Reverse proxy certificate stays "requesting…"

- The DNS name must resolve to the firewall's public address and TCP **80** must reach the
  firewall from the Internet (forward it on the upstream router if needed).
- `diagnose debug service fr0ntier-acme` shows the Let's Encrypt client output; enable
  *Let's Encrypt staging* while testing to avoid rate limits.
- A port-forwarding rule (DNAT) on 80/443 of the same interface conflicts with the proxy and
  is refused at validation.

## Interface names did not change

`.link` renames apply at boot: reboot. Verify the MAC in **Network → Interfaces**.

## Raspberry Pi throttling

`diagnose hardware temperature` decodes the firmware flags. Under-voltage → use the
official power supply; thermal throttling → add a heatsink/fan (Pi 5 active cooler).

## First boot of an image did not finish

The console shows *first boot setup failed*. Log in as root on the console (the password
you chose in the ISO installer, or the one on the console notice), read
`/var/log/fr0ntier-firstboot.log` and run the setup again:

```bash
bash /usr/lib/fr0ntier/firstboot.sh
```

It runs at every boot until `/etc/fr0ntier/running.json` exists. A common cause is a
network card the Debian kernel does not support (no `portN` detected): check
`ip link` and the [requirements](getting-started/requirements.md#network-interfaces-both-editions).

## The image does not boot

- x64: disable **Secure Boot**; on old machines try *legacy / CSM* boot. For a serial
  console choose the *serial console* entry of the ISO (115200 8N1); installed systems
  use both the screen and `ttyS0`.
- Raspberry Pi: the image supports the Pi 3, 4, 400 and CM4 (on the Pi 5 use the
  script). Update the bootloader EEPROM of a Pi 4 if it does not boot from USB.

## An update failed

**System → Updates → Last installation** shows the error and whether the previous
version was restored. Details are in `/var/lib/fr0ntier/update/install-<version>.log`
and in `journalctl -u fr0ntier-update`. If fr0ntier is not running at all:

```bash
sudo fr0ntier update rollback
```

*sha256 … does not match*, *release … has no checksums.txt.sig* or *INVALID release
signature* means the files on GitHub do not match what your version expects: nothing is
installed. Report it in an issue.

## Logs worth attaching to an issue

```bash
fr0ntier version
journalctl -u fr0ntier -u fr0ntier-dns -u fr0ntier-firewall -n 300 --no-pager
cat /var/log/fr0ntier-install.log
```
