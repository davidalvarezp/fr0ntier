#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
#
# Builds the fr0ntier installation images from a release bundle.
#
#   sudo image/build.sh x64 dist/fr0ntier-vX.Y.Z-x64.tar.gz out/
#       fr0ntier-vX.Y.Z-x64.iso       installer (BIOS + UEFI, screen or serial console)
#       fr0ntier-vX.Y.Z-x64.img.xz    ready-to-boot disk (USB stick, dd to a disk)
#       fr0ntier-vX.Y.Z-x64.qcow2     ready-to-boot disk for Proxmox / KVM
#   sudo image/build.sh rpi dist/fr0ntier-vX.Y.Z-arm.tar.gz out/   (on an arm64 machine)
#       fr0ntier-vX.Y.Z-arm-rpi.img.xz  Raspberry Pi 3 / 4 / 400 / CM4 (SD card, USB, NVMe)
#
# Runs as root on a Debian or Ubuntu host with docker (the Debian 13 root
# filesystem is created by mmdebstrap in a debian:trixie container), losetup,
# sfdisk, mkfs.ext4, mkfs.vfat and, for x64, grub-mkrescue, xorriso, mtools,
# mksquashfs and qemu-img. This is what the Release workflow does.
set -Eeuo pipefail

TARGET="${1:-}"; BUNDLE="${2:-}"; OUT="${3:-out}"
if [[ "$TARGET" != x64 && "$TARGET" != rpi ]] || [[ ! -f "$BUNDLE" ]]; then
  echo "usage: $0 x64|rpi <bundle.tar.gz> [outdir]" >&2; exit 2
fi
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMGDIR="$HERE/../packaging/image"
BUNDLE="$(realpath "$BUNDLE")"
mkdir -p "$OUT"; OUT="$(realpath "$OUT")"
WORK="${WORK:-/var/tmp/fr0ntier-image-$TARGET}"
VER="$(basename "$BUNDLE" | sed -nE 's/^fr0ntier-v(.+)-(arm|x64)\.tar\.gz$/\1/p')"
[[ -n "$VER" ]] || { echo "cannot read the version from $BUNDLE" >&2; exit 1; }
SUITE=trixie
MIRROR=http://deb.debian.org/debian
SECURITY=http://deb.debian.org/debian-security
R="$WORK/rootfs"
MNT="$WORK/mnt"
LOOP=""

log() { printf '\n\033[1;32m==> %s\033[0m\n' "$*"; }

# ---------------------------------------------------------------- packages
# fr0ntier runtime (same list as scripts/install.d/10-packages.sh) + a bootable system
PKGS=(
  systemd-sysv udev dbus kmod initramfs-tools zstd busybox tzdata netbase pciutils usbutils
  iproute2 iputils-ping traceroute tcpdump conntrack ethtool iw nftables
  dnsmasq-base wireguard-tools openvpn strongswan-swanctl charon-systemd
  hostapd wpasupplicant chrony ca-certificates curl smartmontools
  nginx dehydrated openssh-server procps less nano openssl unattended-upgrades
  cloud-guest-utils fdisk e2fsprogs dosfstools
)
OPTIONAL=(systemd-networkd nvme-cli wireless-regdb)
case "$TARGET" in
  x64)
    ARCH=amd64
    PKGS+=(linux-image-amd64 grub-pc-bin grub-efi-amd64-bin grub2-common efibootmgr live-boot)
    OPTIONAL+=(firmware-realtek firmware-iwlwifi firmware-misc-nonfree firmware-bnx2 firmware-intel-misc)
    ;;
  rpi)
    ARCH=arm64
    PKGS+=(linux-image-arm64 raspi-firmware)
    OPTIONAL+=(firmware-brcm80211)
    ;;
esac

cleanup() {
  set +e
  local m d
  for m in "$R" "$MNT"; do
    for d in run sys proc dev/pts dev boot/firmware boot/efi; do
      mountpoint -q "$m/$d" 2>/dev/null && umount -lf "$m/$d"
    done
  done
  mountpoint -q "$MNT" 2>/dev/null && umount -lf "$MNT"
  [[ -n "$LOOP" ]] && losetup -d "$LOOP" 2>/dev/null
  LOOP=""
}
trap cleanup EXIT

chroot_mount() {
  mount --bind /dev "$1/dev"
  mount --bind /dev/pts "$1/dev/pts"
  mount -t proc proc "$1/proc"
  mount -t sysfs sysfs "$1/sys"
  mount -t tmpfs tmpfs "$1/run"
}
chroot_umount() {
  local d
  for d in run sys proc dev/pts dev; do umount -lf "$1/$d" 2>/dev/null || true; done
}
in_chroot() {
  chroot "$1" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 \
    DEBIAN_FRONTEND=noninteractive "${@:2}"
}

attach() { # attach IMAGE: sets LOOP and waits for its partitions
  LOOP="$(losetup -fP --show "$1")"
  udevadm settle 2>/dev/null || true
  local _
  for _ in 1 2 3 4 5; do
    [[ -b "${LOOP}p2" ]] && return 0
    partx -u "$LOOP" 2>/dev/null || true
    sleep 1
  done
  [[ -b "${LOOP}p2" ]] || { echo "partitions of $LOOP did not appear" >&2; exit 1; }
}

copy_tree() { # copy_tree SRC DST: everything, numeric owners, modes, xattrs
  tar -C "$1" --numeric-owner --xattrs --xattrs-include='*' "${@:3}" -cf - . |
    tar -C "$2" --numeric-owner --xattrs --xattrs-include='*' -xpf -
}

# ---------------------------------------------------------------- 1. root filesystem
rootfs() {
  log "Debian ${SUITE} ${ARCH} root filesystem (mmdebstrap)"
  rm -rf "${WORK:?}"
  mkdir -p "$WORK"
  cat >"$WORK/mkrootfs.sh" <<MK
set -euo pipefail
apt-get update -q
apt-get install -y -q --no-install-recommends mmdebstrap ca-certificates
pkgs="${PKGS[*]}"
for p in ${OPTIONAL[*]}; do
  if apt-cache show "\$p" >/dev/null 2>&1; then pkgs="\$pkgs \$p"; else echo "optional package \$p not available"; fi
done
mmdebstrap --mode=root --variant=minbase --architectures=${ARCH} \\
  --aptopt='APT::Install-Recommends "false"' \\
  --include="\$(echo \$pkgs | tr ' ' ',')" \\
  ${SUITE} /work/rootfs.tar \\
  "deb ${MIRROR} ${SUITE} main contrib non-free-firmware" \\
  "deb ${MIRROR} ${SUITE}-updates main contrib non-free-firmware" \\
  "deb ${SECURITY} ${SUITE}-security main contrib non-free-firmware"
MK
  docker run --rm --privileged -v "$WORK:/work" "debian:${SUITE}" bash /work/mkrootfs.sh
  mkdir -p "$R"
  tar -C "$R" --numeric-owner --xattrs --xattrs-include='*' -xpf "$WORK/rootfs.tar"
  rm -f "$WORK/rootfs.tar"
}

# ---------------------------------------------------------------- 2. fr0ntier
customize() {
  log "Installing fr0ntier ${VER} into the image"
  local pi=0
  [[ "$TARGET" == rpi ]] && pi=1
  chroot_mount "$R"
  mkdir -p "$R/tmp/bundle"
  tar -xzf "$BUNDLE" -C "$R/tmp/bundle" --strip-components=1
  in_chroot "$R" FR0NTIER_IS_PI=$pi bash /tmp/bundle/install.sh --image --binary /tmp/bundle/fr0ntier
  rm -rf "${R:?}/tmp/bundle"

  echo fr0ntier >"$R/etc/hostname"
  printf '127.0.0.1\tlocalhost\n127.0.1.1\tfr0ntier\n::1\t\tlocalhost ip6-localhost ip6-loopback\n' >"$R/etc/hosts"
  # unique per machine: created at the first boot
  rm -f "$R"/etc/ssh/ssh_host_*
  : >"$R/etc/machine-id"
  rm -f "$R/var/lib/dbus/machine-id"
  # no root password in the image: the first boot (or the ISO installer) sets it
  in_chroot "$R" passwd -l root >/dev/null
  if [[ "$TARGET" == x64 ]]; then
    install -m 0644 "$IMGDIR/grub-default" "$R/etc/default/grub"
    mkdir -p "$R/boot/efi"
  else
    mkdir -p "$R/boot/firmware"
    install -m 0644 "$IMGDIR/fr0ntier-setup.txt" "$R/boot/firmware/fr0ntier-setup.txt"
    # raspi-firmware copies the kernel, initrd, DTBs, config.txt and cmdline.txt
    # (root=LABEL=RASPIROOT) to /boot/firmware from its kernel hooks
    printf 'ROOTPART=LABEL=RASPIROOT\nCONSOLES="auto"\n' >"$R/etc/default/raspi-firmware"
    local kver
    kver="$(find "$R/lib/modules" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort -V | tail -1)"
    in_chroot "$R" update-initramfs -u -k "$kver"
    if [[ -x "$R/etc/kernel/postinst.d/z50-raspi-firmware" ]]; then
      in_chroot "$R" /etc/kernel/postinst.d/z50-raspi-firmware "$kver"
    fi
    local f
    for f in config.txt cmdline.txt; do
      [[ -f "$R/boot/firmware/$f" ]] || { echo "raspi-firmware did not write /boot/firmware/$f" >&2; exit 1; }
    done
  fi
  in_chroot "$R" apt-get clean
  chroot_umount "$R"
  find "$R/var/lib/apt/lists" -mindepth 1 -delete
  find "$R/tmp" "$R/var/tmp" -mindepth 1 -delete
  find "$R/var/log" -type f -name '*.gz' -delete
  rm -f "$R"/var/cache/apt/*.bin
}

# ---------------------------------------------------------------- 3a. x64 disk image
disk_x64() {
  log "x64 disk image (GPT, BIOS + UEFI)"
  local img="$WORK/disk.img" uroot uefi
  rm -f "$img"
  truncate -s 3584M "$img"
  sfdisk --quiet --label gpt "$img" <<SFDISK
size=1MiB, type=21686148-6449-6E6F-744E-656564454649, name=bios
size=256MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=efi
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=root
SFDISK
  attach "$img"
  mkfs.vfat -F 32 -n FR0NTIEREFI "${LOOP}p2" >/dev/null
  mkfs.ext4 -q -m 1 -L FR0NTIER_ROOT "${LOOP}p3"
  mkdir -p "$MNT"
  mount "${LOOP}p3" "$MNT"
  copy_tree "$R" "$MNT"
  mount "${LOOP}p2" "$MNT/boot/efi"
  uroot="$(blkid -s UUID -o value "${LOOP}p3")"
  uefi="$(blkid -s UUID -o value "${LOOP}p2")"
  printf '# fr0ntier\nUUID=%s  /          ext4  defaults,noatime,errors=remount-ro  0 1\nUUID=%s   /boot/efi  vfat  umask=0077                          0 2\n' \
    "$uroot" "$uefi" >"$MNT/etc/fstab"
  chroot_mount "$MNT"
  in_chroot "$MNT" dpkg --purge live-boot live-boot-initramfs-tools || true
  in_chroot "$MNT" update-initramfs -u -k all
  in_chroot "$MNT" grub-install --target=i386-pc --boot-directory=/boot "$LOOP"
  in_chroot "$MNT" grub-install --target=x86_64-efi --efi-directory=/boot/efi --boot-directory=/boot --removable --no-nvram
  in_chroot "$MNT" update-grub
  # boot by UUID, never by the build machine's loop device
  sed -i -E "s#root=/dev/loop[0-9]+p3#root=UUID=${uroot}#g" "$MNT/boot/grub/grub.cfg"
  grep -q "root=UUID=${uroot}" "$MNT/boot/grub/grub.cfg" || { echo "grub.cfg does not boot by UUID" >&2; exit 1; }
  chroot_umount "$MNT"
  umount "$MNT/boot/efi"
  umount "$MNT"
  losetup -d "$LOOP"; LOOP=""
  log "compressing the disk image"
  qemu-img convert -f raw -O qcow2 -c "$img" "$OUT/fr0ntier-v${VER}-x64.qcow2"
  xz -T0 -6 -c "$img" >"$OUT/fr0ntier-v${VER}-x64.img.xz"
  rm -f "$img"
}

# ---------------------------------------------------------------- 3b. x64 installer ISO
iso_x64() {
  log "x64 installer ISO (live system + installer)"
  local iso="$WORK/iso" svc
  install -m 0644 "$IMGDIR/fr0ntier-installer.service" "$IMGDIR/fr0ntier-installer-serial.service" "$R/etc/systemd/system/"
  # the live system only runs the installer: fr0ntier itself and ssh stay off
  for svc in fr0ntier.service fr0ntier-dns.service fr0ntier-dhcp.service fr0ntier-proxy.service fr0ntier-firstboot.service ssh.service; do
    mkdir -p "$R/etc/systemd/system/$svc.d"
    install -m 0644 "$IMGDIR/fr0ntier-live.conf" "$R/etc/systemd/system/$svc.d/fr0ntier-live.conf"
  done
  chroot_mount "$R"
  in_chroot "$R" systemctl enable fr0ntier-installer.service fr0ntier-installer-serial.service
  in_chroot "$R" update-initramfs -u -k all
  chroot_umount "$R"
  rm -rf "${iso:?}"
  mkdir -p "$iso/live" "$iso/boot/grub"
  cp "$(find "$R/boot" -maxdepth 1 -name 'vmlinuz-*' | sort -V | tail -1)" "$iso/live/vmlinuz"
  cp "$(find "$R/boot" -maxdepth 1 -name 'initrd.img-*' | sort -V | tail -1)" "$iso/live/initrd.img"
  mksquashfs "$R" "$iso/live/filesystem.squashfs" -noappend -comp xz -quiet -wildcards -e 'proc/*' 'sys/*' 'dev/*' 'run/*'
  cat >"$iso/boot/grub/grub.cfg" <<GRUB
set timeout=10
set default=0
insmod all_video
serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1
terminal_input console serial
terminal_output console serial
menuentry "Install fr0ntier ${VER}" {
  linux /live/vmlinuz boot=live components quiet fr0ntier.installer=1
  initrd /live/initrd.img
}
menuentry "Install fr0ntier ${VER} (serial console 115200)" {
  linux /live/vmlinuz boot=live components fr0ntier.installer=1 fr0ntier.serial=1 console=tty0 console=ttyS0,115200n8
  initrd /live/initrd.img
}
GRUB
  grub-mkrescue -o "$OUT/fr0ntier-v${VER}-x64.iso" "$iso" -- -volid FR0NTIER
  rm -rf "${iso:?}"
}

# ---------------------------------------------------------------- 3c. Raspberry Pi image
image_rpi() {
  log "Raspberry Pi image (MBR: firmware FAT + ext4 root)"
  local img="$WORK/rpi.img"
  rm -f "$img"
  truncate -s 3G "$img"
  sfdisk --quiet --label dos "$img" <<SFDISK
start=4MiB, size=508MiB, type=c, bootable
type=83
SFDISK
  attach "$img"
  mkfs.vfat -F 32 -n RASPIFIRM "${LOOP}p1" >/dev/null
  mkfs.ext4 -q -m 1 -L RASPIROOT "${LOOP}p2"
  mkdir -p "$MNT"
  mount "${LOOP}p2" "$MNT"
  copy_tree "$R" "$MNT" --exclude='./boot/firmware/*'
  mkdir -p "$MNT/boot/firmware"
  mount "${LOOP}p1" "$MNT/boot/firmware"
  cp -r "$R/boot/firmware/." "$MNT/boot/firmware/"
  printf '# fr0ntier\nLABEL=RASPIROOT  /              ext4  rw,noatime,errors=remount-ro  0 1\nLABEL=RASPIFIRM  /boot/firmware vfat  rw,umask=0077                0 2\n' >"$MNT/etc/fstab"
  if ! grep -q 'root=LABEL=RASPIROOT' "$MNT/boot/firmware/cmdline.txt"; then
    echo "unexpected cmdline.txt:" >&2; cat "$MNT/boot/firmware/cmdline.txt" >&2; exit 1
  fi
  umount "$MNT/boot/firmware"
  umount "$MNT"
  losetup -d "$LOOP"; LOOP=""
  log "compressing the image"
  xz -T0 -6 -c "$img" >"$OUT/fr0ntier-v${VER}-arm-rpi.img.xz"
  rm -f "$img"
}

rootfs
customize
case "$TARGET" in
  x64) disk_x64; iso_x64 ;;
  rpi) image_rpi ;;
esac
cleanup
trap - EXIT
rm -rf "${WORK:?}"
log "images in $OUT"
ls -la "$OUT"
