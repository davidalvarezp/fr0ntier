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

## Interface names did not change

`.link` renames apply at boot: reboot. Verify the MAC in **Network → Interfaces**.

## Raspberry Pi throttling

`diagnose hardware temperature` decodes the firmware flags. Under-voltage → use the
official power supply; thermal throttling → add a heatsink/fan (Pi 5 active cooler).

## Logs worth attaching to an issue

```bash
fr0ntier version
journalctl -u fr0ntier -u fr0ntier-dns -u fr0ntier-firewall -n 300 --no-pager
cat /var/log/fr0ntier-install.log
```
