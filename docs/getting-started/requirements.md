# Requirements

fr0ntier ships in **two editions built from the same source**, with exactly the same
features. Pick the one that matches your hardware. The installer detects it automatically.

| Edition | Architecture | Runs on | Release file |
|---|---|---|---|
| **ARM** | arm64 / aarch64 | Raspberry Pi 3, 4 and 5, ARM boards (Rock, Orange Pi, NanoPi…), ARM servers and cloud instances | `fr0ntier-vX.Y.Z-arm.tar.gz` |
| **x64** | x86-64 / amd64 | PCs, mini-PCs and fanless appliances (Intel N100 and similar), servers, virtual machines (Proxmox, VMware, Hyper-V, VirtualBox), VPS | `fr0ntier-vX.Y.Z-x64.tar.gz` |

The **images** (x64 ISO / disk / qcow2 and the Raspberry Pi 3/4 image) already contain
Debian 13; see [Installation](installation.md). The **script** installation needs
**Debian 13 *trixie*** (64-bit) with systemd. Debian derivatives based on trixie
usually work but are not tested.

| Hardware | Image | Script |
|---|---|---|
| PC, mini-PC, appliance, server (x64) | ISO or disk image | Debian 13 amd64 |
| Virtual machine (x64) | qcow2 (Proxmox, KVM), ISO (any hypervisor) | Debian 13 amd64 |
| Raspberry Pi 3, 4, 400, CM4 | Raspberry Pi image | Debian 13 arm64 |
| Raspberry Pi 5 | – (no Debian 13 kernel support yet) | Raspberry Pi OS Lite 64-bit (trixie) |
| Other ARM boards | – | the board's Debian 13 arm64 image |

## ARM edition

| | Minimum | Recommended |
|---|---|---|
| Board | Raspberry Pi 3B / 3B+ (1 GB) | **Raspberry Pi 4 (4 GB)** or **Raspberry Pi 5 (4–8 GB)**; any arm64 board supported by Debian |
| CPU | 4× Cortex-A53 | Cortex-A72 / A76 or better |
| RAM | 1 GB | 2 GB+ (large blocklists, long session tracking, many VPN users) |
| Storage | 8 GB microSD (A1) | 32 GB A2 microSD, or **NVMe / USB SSD** for long retention |
| OS | fr0ntier Raspberry Pi image (Pi 3/4) or Debian 13 arm64 | Debian 13 minimal arm64 (Raspberry Pi OS Lite 64-bit based on trixie on the Pi 5) |

!!! warning "32-bit images are not supported"
    Install the **64-bit (arm64)** image. The installer refuses `armv7l` systems.

On a Raspberry Pi the installer also applies board-specific tuning: `noatime` on SD
cards, hardware watchdog and CPU governor. The dashboard shows SoC temperature and
the firmware throttling / under-voltage flags.

!!! tip "Power"
    Use the official power supply. Under-voltage and thermal throttling are shown on
    the dashboard and raise alerts.

## x64 edition

| | Minimum | Recommended |
|---|---|---|
| Machine | Any 64-bit x86 CPU, 2 cores | Intel N100 / N305 or AMD Ryzen embedded mini-PC with 2+ Intel NICs |
| RAM | 1 GB | 4 GB+ |
| Storage | 8 GB | 32 GB+ SSD / NVMe |
| NICs | 1 | 2 or more (Intel i210 / i211 / i226 work out of the box with the Debian kernel) |
| OS | fr0ntier x64 image, or Debian 13 amd64 | Debian 13 minimal amd64 (netinst, *SSH server* + *standard system utilities* only) |

### Virtual machines

fr0ntier runs well as a VM, which is also the easiest way to evaluate it.

- Give the VM **two virtual NICs** (WAN + LAN), each attached to its own bridge /
  virtual switch, and use **virtio** (or vmxnet3 on VMware) network drivers.
- 1 vCPU and 1 GB of RAM are enough for a lab; 2 vCPU / 2 GB for production.
- On Proxmox, disable the Proxmox firewall on the VM NICs so it does not filter
  traffic before fr0ntier sees it.
- For PCI passthrough of physical NICs, fr0ntier behaves like on bare metal.
- On a VPS with a single public interface use the `mgmt` preset and protect the
  management port with a trusted-hosts list or a VPN before exposing it.

The installer detects virtualisation and prints a reminder about the NICs.

## Network interfaces (both editions)

fr0ntier works with any number of interfaces:

| Interfaces | Typical design |
|---|---|
| 1 × Ethernet | LAN on Ethernet + **WAN over WireGuard** to a VPS (guide: [WAN over WireGuard](../guides/wireguard-wan.md)) |
| 1 × Ethernet + Wi-Fi | Ethernet = WAN, Wi-Fi = LAN access point ([guide](../guides/wifi-lan.md)) — or the opposite with Wi-Fi as client |
| 2+ × Ethernet | Classic router/firewall, VLANs, DMZ, multi-WAN with failover ([guide](../guides/multi-nic.md)) |

USB 3 gigabit adapters based on **Realtek RTL8153** or **ASIX AX88179** work out of
the box with the Debian kernel. Ports are pinned to their MAC address, so names stay
stable even if enumeration order changes.

!!! tip "Wi-Fi as access point"
    On-board Wi-Fi (Raspberry Pi or mini-PC) works as an access point but supports a
    limited number of clients and modest throughput. For a busy wireless network use
    a dedicated access point behind a LAN port.

## Storage and retention

Metrics are stored locally with automatic downsampling. Each series costs about
4 bytes per stored point. Defaults (24 h raw, 7 d at 1 min, 30 d at 5 min, 1 year
hourly) use roughly **145 KB per series** — around 20–40 MB for a typical box.
With an SSD or NVMe (Pi 5 + M.2 HAT, or any x64 machine) you can keep raw data for
weeks and hourly data for years.

On microSD the installer enables `noatime`, limits journald and fr0ntier writes the
metric store every 30 minutes to minimise wear.
