# First steps

## 1. Change the password and enable 2FA

At first login Vixia asks for a new password. Then open
**user menu → My account & 2FA** and scan the QR code with any TOTP app.

## 2. Review the interfaces

**Network → Interfaces** lists your ports (`port1`, `port2`, `wifi1`…) with their
live status and the detected hardware. For each interface set:

- **Role** (WAN, LAN, DMZ, management…) — used by NAT defaults and the dashboard.
- **Addressing**: static, DHCP client or none; IPv6 (SLAAC, DHCPv6, static).
- **Administrative access**: which firewall services answer on that interface
  (HTTPS, SSH, ping, DNS, DHCP, NTP, Prometheus). Keep HTTPS/SSH off the WAN.

## 3. Make a change and commit

Every edit goes to the **candidate** configuration; the **Commit** button in the top
bar shows how many changes are pending. Click it to review:

- the structured list of changes and the change journal,
- the rule analysis (shadowed or permissive rules…),
- every system file that will change, as a diff.

Leave **commit-confirmed** enabled for anything that could cut your access: after the
commit a banner counts down and you must click **Confirm changes**. If you cannot (the
change locked you out), Vixia rolls back automatically.

![Commit review](../assets/screenshots/commit-dark.png)
