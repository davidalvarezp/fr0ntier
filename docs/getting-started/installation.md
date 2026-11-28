# Installation

## 1. Prepare the system

1. Flash **Debian 13 arm64** (for Raspberry Pi: <https://raspi.debian.net>) or
   Raspberry Pi OS Lite 64-bit based on trixie.
2. Boot, log in (console or SSH) and update:

    ```bash
    apt-get update && apt-get -y full-upgrade
    apt-get install -y git
    ```

## 2. Get fr0ntier and run the installer

```bash
git clone https://github.com/davidalvarezp/fr0ntier.git
cd fr0ntier
sudo ./install.sh
```

The installer is **modular** (`scripts/install.d/NN-*.sh`) and logs everything to
`/var/log/fr0ntier-install.log`:

| Module | What it does |
|---|---|
| `00-preflight` | Checks Debian release, arm64 architecture, RAM, disk, board model, existing installation |
| `10-packages` | Installs nftables, dnsmasq-base, WireGuard tools, OpenVPN, strongSwan, hostapd, wpa_supplicant, chrony, nginx, dehydrated, tcpdump, conntrack, smartmontools… and disables their stock services (fr0ntier runs them with its own units) |
| `20-users-dirs` | Creates the unprivileged `fr0ntier-dns` user and the directory layout |
| `30-binary` | Downloads the release binary for your architecture and verifies its SHA-256 — or builds it from source with Go if no release exists |
| `40-system` | Kernel modules, sysctl, journald limits, hardware watchdog, local resolver |
| `50-network` | Detects NICs, names them `port1…`/`wifi1…`, asks for a preset, creates the first configuration, migrates networking to systemd-networkd |
| `60-services` | Installs and enables the systemd units |
| `70-raspberry` | `noatime` on SD cards, watchdog, CPU governor |
| `90-finalize` | Prints the URL and credentials, offers to reboot |

### Presets

| Preset | Result |
|---|---|
| `mgmt` *(default)* | Keeps the current addressing of the management interface; nothing is forwarded yet. Safest choice: configure the rest in the web UI. |
| `router` | `port1` = WAN (DHCP, gateway monitoring), `port2` = LAN `192.168.10.1/24` with DHCP, DNS, NTP; policy LAN→WAN with NAT. |
| `wifi-lan` | Ethernet = WAN (DHCP), Wi-Fi = LAN access point (SSID `fr0ntier`, **change the passphrase**). |
| `wg-wan` | Single Ethernet = LAN, WireGuard tunnel `wgwan` prepared as WAN towards a VPS (fill in the peer and enable it). |

### Non-interactive installation

```bash
sudo ./install.sh --yes --preset router --lan-addr 10.10.0.1/24 \
  --hostname fw-home --timezone Europe/Madrid --no-reboot
```

All options: `./install.sh --help`.

## 3. Reboot and log in

A reboot is required so the ports get their new names and networking moves to
systemd-networkd. Then browse to:

```
https://<firewall-ip>:8443
```

The certificate is self-signed (generated on the device); accept it or upload your
own later. The administrator password is printed at the end of the installation and
saved in `/root/fr0ntier-credentials.txt`; you must change it at first login.

!!! tip "Lost the password?"
    On the console or via SSH run `sudo fr0ntier passwd admin`.
