# Installation

## 1. Prepare the system

1. Flash **Debian 13 arm64** (for Raspberry Pi: <https://raspi.debian.net>) or
   Raspberry Pi OS Lite 64-bit based on trixie.
2. Boot, log in (console or SSH) and update:

    ```bash
    apt-get update && apt-get -y full-upgrade
    apt-get install -y git
    ```

## 2. Get Vixia and run the installer

```bash
git clone https://github.com/davidalvarezp/vixia.git
cd vixia
sudo ./install.sh
```

The installer is **modular** (`scripts/install.d/NN-*.sh`) and logs everything to
`/var/log/vixia-install.log`:

| Module | What it does |
|---|---|
| `00-preflight` | Checks Debian release, arm64 architecture, RAM, disk, board model, existing installation |
| `10-packages` | Installs nftables, dnsmasq-base, WireGuard tools, OpenVPN, strongSwan, hostapd, wpa_supplicant, chrony, tcpdump, conntrack, smartmontools… and disables their stock services |
| `20-users-dirs` | Creates the unprivileged `vixia-dns` user and the directory layout |
| `30-binary` | Downloads the release binary for your architecture and verifies its SHA-256 — or builds it from source with Go if no release exists |
| `40-system` | Kernel modules, sysctl, journald limits, hardware watchdog, local resolver |
| `50-network` | Detects NICs, names them `port1…`/`wifi1…`, asks for a preset, creates the first configuration, migrates networking to systemd-networkd |
| `60-services` | Installs and enables the systemd units |
| `70-raspberry` | `noatime` on SD cards, watchdog, CPU governor |
| `90-finalize` | Prints the URL and credentials, offers to reboot |
