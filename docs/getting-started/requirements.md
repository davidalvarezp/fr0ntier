# Hardware requirements

fr0ntier targets **64-bit ARM (arm64 / aarch64)** and is developed on a Raspberry Pi 5.
It also runs on amd64 for development and virtual machines.

## Boards

| | Minimum | Recommended |
|---|---|---|
| Board | Raspberry Pi 3B / 3B+ (1 GB) | **Raspberry Pi 4 (4 GB)** or **Raspberry Pi 5 (4–8 GB)**; any arm64 board or mini-PC supported by Debian |
| CPU | 4× Cortex-A53 | Cortex-A72 / A76 or better |
| RAM | 1 GB | 2 GB+ (large blocklists, long session tracking, many VPN peers) |
| Storage | 8 GB microSD (A1) | 32 GB A2 microSD, or **NVMe / USB SSD** for long retention |
| OS | Debian 13 *trixie* arm64 | Debian 13 minimal arm64 (or Raspberry Pi OS Lite 64-bit based on trixie) |

!!! warning "32-bit images are not supported"
    Install the **arm64** image. The installer refuses `armv7l` systems.

## Network interfaces

fr0ntier works with any number of interfaces:

| Interfaces | Typical design |
|---|---|
| 1 × Ethernet | LAN on Ethernet + **WAN over WireGuard** to a VPS (guide: [WAN over WireGuard](../guides/wireguard-wan.md)) |
| 1 × Ethernet + Wi-Fi | Ethernet = WAN, on-board Wi-Fi = LAN access point ([guide](../guides/wifi-lan.md)) — or the opposite with Wi-Fi as client |
| 2+ × Ethernet | Classic router/firewall, VLANs, DMZ, multi-WAN with failover ([guide](../guides/multi-nic.md)) |

USB 3 gigabit adapters based on **Realtek RTL8153** or **ASIX AX88179** work out of
the box with the Debian kernel. Ports are pinned to their MAC address, so names stay
stable even if USB enumeration order changes.

!!! tip "On-board Wi-Fi as access point"
    The Raspberry Pi on-board Wi-Fi works as an access point but supports a limited
    number of clients and modest throughput. For a busy wireless network use a
    dedicated access point behind a LAN port.

## Storage and retention

Metrics are stored locally with automatic downsampling. Each series costs about
4 bytes per stored point. Defaults (24 h raw, 7 d at 1 min, 30 d at 5 min, 1 year
hourly) use roughly **145 KB per series** — around 20–40 MB for a typical box.
With NVMe (e.g. Pi 5 + M.2 HAT) you can keep raw data for weeks and hourly data for years.

On microSD the installer enables `noatime`, limits journald and fr0ntier writes the
metric store every 30 minutes to minimise wear.

## Power

Use the official power supply. fr0ntier reads the Raspberry Pi firmware throttling
flags: under-voltage and thermal throttling are shown on the dashboard and raise
alerts.
