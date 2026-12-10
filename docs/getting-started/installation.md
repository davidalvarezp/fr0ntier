# Installation

fr0ntier can be installed in two ways, with the same result:

| | **Image** (recommended) | **Script** |
|---|---|---|
| What | A complete system (Debian 13 + fr0ntier) ready to boot | `install.sh` on an existing Debian 13 minimal |
| Files | `.iso`, `.img.xz`, `.qcow2`, Raspberry Pi `.img.xz` | the repository, or a release bundle `.tar.gz` |
| Best for | Dedicated firewalls, mini-PCs, VMs, Raspberry Pi 3/4 | Raspberry Pi 5, ARM boards, VPS, machines you already installed |

Every file is published on the [GitHub releases](https://github.com/davidalvarezp/fr0ntier/releases)
page together with `checksums.txt` (SHA-256 of every file) and `checksums.txt.sig`
(Ed25519 signature of the release key, see [Updates](upgrade.md#how-updates-are-verified)).

```bash
sha256sum -c checksums.txt --ignore-missing     # check what you downloaded
```

## A. Install from an image

| File | For |
|---|---|
| `fr0ntier-vX.Y.Z-x64.iso` | Installer for PCs, mini-PCs and appliances: BIOS and UEFI, screen or serial console |
| `fr0ntier-vX.Y.Z-x64.img.xz` | Ready-to-boot disk: write it to a USB stick, SSD or disk |
| `fr0ntier-vX.Y.Z-x64.qcow2` | Virtual machines (Proxmox, KVM, libvirt) |
| `fr0ntier-vX.Y.Z-arm-rpi.img.xz` | Raspberry Pi 3, 4, 400 and CM4 (SD card, USB or NVMe) |

!!! warning "Secure Boot"
    The x64 images use an unsigned boot loader: disable **Secure Boot** in the
    firmware settings (UEFI) before booting them.

### x64: installer ISO

1. Write the ISO to a USB stick (≥ 1 GB) with [balenaEtcher](https://etcher.balena.io),
   [Rufus](https://rufus.ie) (*DD image* mode) or `dd`:

    ```bash
    sudo dd if=fr0ntier-vX.Y.Z-x64.iso of=/dev/sdX bs=4M conv=fsync status=progress
    ```

2. Boot the machine from the stick. Choose **Install fr0ntier** (screen and keyboard) or
   **Install fr0ntier (serial console 115200)** for headless appliances.
3. The installer asks for:
    - the **disk** to install on (everything on it is erased: type `erase` to confirm),
    - the **hostname**,
    - the **root** password for the console (8+ characters) and, optionally, an SSH
      public key: SSH as root only accepts keys,
    - the password of the web administrator **admin** (10+ characters with three of:
      lowercase, uppercase, digits, symbols), or empty to get a random one,
    - the initial setup: **router** (port1 = WAN, port2 = LAN with DHCP and DNS, needs
      two ports) or **mgmt** (a single port on DHCP, configure the rest in the web
      interface), and the LAN address for *router*.
4. Remove the stick when asked and let the machine reboot.

At the first boot fr0ntier detects the network ports, creates the configuration and
**reboots once by itself**. The console then shows the address of the web interface
(and the initial credentials if you left the admin password empty).

### x64: disk image (`.img.xz`) and virtual machines (`.qcow2`)

The disk image boots directly, without an installer: write it to the target disk (or a
USB stick) with balenaEtcher, Rufus or:

```bash
xz -dc fr0ntier-vX.Y.Z-x64.img.xz | sudo dd of=/dev/sdX bs=4M conv=fsync status=progress
```

**Proxmox VE** (on the Proxmox host, with the qcow2 uploaded to it):

```bash
qm create 200 --name fr0ntier --memory 2048 --cores 2 --cpu host --ostype l26 \
  --net0 virtio,bridge=vmbr0 --net1 virtio,bridge=vmbr1 --serial0 socket
qm importdisk 200 fr0ntier-vX.Y.Z-x64.qcow2 local-lvm
qm set 200 --scsihw virtio-scsi-single --scsi0 local-lvm:vm-200-disk-0 --boot order=scsi0
qm resize 200 scsi0 16G
qm start 200
```

`net0` becomes **port1** (WAN) and `net1` **port2** (LAN). Disable the Proxmox firewall
on both NICs. The root filesystem grows to the size of the disk at the first boot.

With no settings file, the first boot chooses **router** when there are two or more
Ethernet ports and **mgmt** otherwise, generates random passwords for root and admin and
shows them on the console (they are also saved in `/root/fr0ntier-credentials.txt`).
The web password must be changed at the first login; the console notice disappears then.

### Raspberry Pi 3, 4, 400 and CM4

1. Write `fr0ntier-vX.Y.Z-arm-rpi.img.xz` to the SD card (or USB / NVMe drive) with
   [Raspberry Pi Imager](https://www.raspberrypi.com/software/) (*Use custom*) or
   balenaEtcher.
2. *Optional:* before the first boot, open the **RASPIFIRM** partition of the card from
   any computer and edit `fr0ntier-setup.txt` (see below).
3. Insert the card, connect the network and power on. The first boot takes a minute or
   two and reboots once.

!!! note "Raspberry Pi 5"
    The Debian 13 kernel does not support the Raspberry Pi 5 yet. On a Pi 5, flash
    **Raspberry Pi OS Lite (64-bit)**, based on Debian 13, and use the
    [script installation](#b-install-with-the-script-on-debian-13).

### Settings for the first boot (`fr0ntier-setup.txt`)

The images read an optional `KEY=VALUE` file at the first boot: `fr0ntier-setup.txt`
on the boot partition of the Raspberry Pi image, or `/etc/fr0ntier-setup.conf` on any
image (the ISO installer writes it for you). Only these keys are read; the file is
never executed and is reset after it is used.

| Key | Meaning | Default |
|---|---|---|
| `PRESET` | `router`, `mgmt`, `wifi-lan` or `wg-wan` (see [Presets](#presets)) | `router` with 2+ Ethernet ports, otherwise `mgmt` |
| `HOSTNAME` | host name | `fr0ntier` |
| `TIMEZONE` | e.g. `Europe/Madrid` | `UTC` |
| `LAN_ADDR` | LAN address of the router preset | `192.168.10.1/24` |
| `ADMIN_PASSWORD` | password of the web administrator `admin` | random, shown on the console |
| `ROOT_PASSWORD` | password of root on the console (SSH as root only accepts keys) | random, shown on the console |
| `SSH_KEY` | a public key added to `/root/.ssh/authorized_keys` | none |

```ini
PRESET=router
HOSTNAME=fw-home
TIMEZONE=Europe/Madrid
LAN_ADDR=192.168.1.1/24
SSH_KEY=ssh-ed25519 AAAA... you@laptop
```

## B. Install with the script on Debian 13

### 1. Prepare the system

#### ARM edition (Raspberry Pi and ARM boards)

1. Flash **Debian 13 arm64** to the microSD card or SSD:
    - Raspberry Pi: tested images at <https://raspi.debian.net> (or Raspberry Pi OS
      Lite **64-bit** based on trixie, flashed with Raspberry Pi Imager; required on
      the Raspberry Pi 5).
    - Other boards: the vendor's Debian 13 arm64 image, or the official Debian
      installer if the board supports UEFI.
2. Boot, log in (console or SSH) and update:

    ```bash
    apt-get update && apt-get -y full-upgrade
    apt-get install -y git
    ```

!!! tip "Raspberry Pi"
    Prefer an SSD/NVMe on the Pi 4/5 if you plan to keep long metric history. The
    installer applies Pi-specific tuning automatically (`70-raspberry`).

#### x64 edition (PCs, mini-PCs and virtual machines)

1. Download the **Debian 13 amd64 netinst** image from <https://www.debian.org/download>
   and write it to a USB stick (or attach the ISO to the VM).
2. Install a minimal system: in *Software selection* keep only **SSH server** and
   **standard system utilities** (no desktop environment). Use the whole disk; a
   single partition is fine.
3. For a virtual machine, create it with **two virtual NICs** (WAN + LAN) on separate
   bridges, using **virtio** drivers (vmxnet3 on VMware).
4. Boot, log in and update:

    ```bash
    apt-get update && apt-get -y full-upgrade
    apt-get install -y git
    ```

### 2. Get fr0ntier and run the installer

```bash
git clone https://github.com/davidalvarezp/fr0ntier.git
cd fr0ntier
sudo ./install.sh
```

The installer downloads the release of your edition and checks its signature and
checksum before installing it. It is **modular** (`scripts/install.d/NN-*.sh`) and
logs everything to `/var/log/fr0ntier-install.log`:

| Module | What it does |
|---|---|
| `00-preflight` | Checks Debian release, architecture and edition (ARM / x64), RAM, disk, board model, virtualisation, existing installation |
| `10-packages` | Installs nftables, dnsmasq-base, WireGuard tools, OpenVPN, strongSwan, hostapd, wpa_supplicant, chrony, nginx, dehydrated, tcpdump, conntrack, smartmontools, unattended-upgrades… and disables their stock services (fr0ntier runs them with its own units) |
| `20-users-dirs` | Creates the unprivileged `fr0ntier-dns` user and the directory layout |
| `30-binary` | Downloads the release bundle of your edition, verifies its Ed25519 signature and SHA-256, or builds the binary from source with Go if no release exists |
| `40-system` | Kernel modules, sysctl, journald limits, hardware watchdog, local resolver, automatic Debian security updates |
| `50-network` | Detects NICs, names them `port1…`/`wifi1…`, asks for a preset, creates the first configuration, migrates networking to systemd-networkd |
| `60-services` | Installs and enables the systemd units and keeps a copy of the installer for updates |
| `70-raspberry` | Raspberry Pi only: `noatime` on SD cards, watchdog, CPU governor (skipped on x64) |
| `90-finalize` | Prints the URL and credentials, offers to reboot |

#### Presets

| Preset | Result |
|---|---|
| `mgmt` *(default)* | Keeps the current addressing of the management interface; nothing is forwarded yet. Safest choice: configure the rest in the web UI. |
| `router` | `port1` = WAN (DHCP, gateway monitoring), `port2` = LAN `192.168.10.1/24` with DHCP, DNS, NTP; policy LAN→WAN with NAT. |
| `wifi-lan` | Ethernet = WAN (DHCP), Wi-Fi = LAN access point (SSID `fr0ntier`, **change the passphrase**). |
| `wg-wan` | Single Ethernet = LAN, WireGuard tunnel `wgwan` prepared as WAN towards a VPS (fill in the peer and enable it). |

New installations only accept administration (HTTPS and SSH) from **private
networks** (10/8, 172.16/12, 192.168/16, fc00::/7, fe80::/10) and from the address the
installer was run from over SSH. Edit the list in **System → Settings → Administration
→ Trusted hosts**. The images also close the web interface and SSH on the WAN port: it
only answers ping.

#### Non-interactive installation

```bash
sudo ./install.sh --yes --preset router --lan-addr 10.10.0.1/24 \
  --hostname fw-home --timezone Europe/Madrid --no-reboot
```

All options: `./install.sh --help`.

#### Offline installation from a release bundle

Each release has one self-contained bundle per edition: the binary **and** the
installer.

| Edition | File |
|---|---|
| ARM | `fr0ntier-vX.Y.Z-arm.tar.gz` |
| x64 | `fr0ntier-vX.Y.Z-x64.tar.gz` |

```bash
sha256sum -c checksums.txt --ignore-missing
tar -xzf fr0ntier-vX.Y.Z-x64.tar.gz                    # or -arm.tar.gz
cd fr0ntier-vX.Y.Z-x64
sudo ./install.sh                                      # uses the binary in the bundle
```

Add `--skip-packages` if the Debian packages are already installed.
`--from-source` (from a clone of the repository) builds the binary locally with Go.

### 3. Reboot and log in

A reboot is required so the ports get their new names and networking moves to
systemd-networkd.

## Log in

Browse to:

```
https://<firewall-ip>:8443
```

The certificate is self-signed (generated on the device); accept it or upload your
own later. The administrator password is shown at the end of the installation (or on
the console of an image) and saved in `/root/fr0ntier-credentials.txt`; you must change
it at the first login. Delete that file afterwards.

!!! tip "Lost the password?"
    On the console or via SSH run `sudo fr0ntier passwd admin`.
