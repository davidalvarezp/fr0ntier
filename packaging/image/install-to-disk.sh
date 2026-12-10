#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
#
# fr0ntier installer of the ISO image: runs on the live system (tty1 or the
# serial console), copies fr0ntier to a disk, makes it bootable with BIOS and
# UEFI, and leaves the network setup to the first boot of the installed system.
set -Euo pipefail
umask 022

LIVE=/run/live/rootfs/filesystem.squashfs
T=/mnt/fr0ntier-target
VER="$(tr -d '[:space:]' </usr/share/fr0ntier/VERSION 2>/dev/null || echo '?')"
G=$'\e[1;32m'; Y=$'\e[1;33m'; R=$'\e[1;31m'; B=$'\e[1m'; N=$'\e[0m'
LOG=/tmp/fr0ntier-install.log

say()  { printf '%s\n' "$*"; }
step() { printf '\n%s==>%s %s%s%s\n' "$G" "$N" "$B" "$*" "$N"; }
# install_fr0ntier runs in a subshell: fail ends the attempt, run stops on any error
fail() { printf '\n%s[✗] %s%s\n' "$R" "$*" "$N"; exit 1; }
try()  { printf '    $ %s\n' "$*" >>"$LOG"; "$@" >>"$LOG" 2>&1; }
run()  { try "$@" || fail "command failed: $* (see $LOG)"; }

ask() { # ask VAR "question" default
  local __v="$1" q="$2" d="${3:-}" a=""
  read -r -p "  $q${d:+ [$d]}: " a || true
  printf -v "$__v" '%s' "${a:-$d}"
}

ask_password() { # ask_password VAR "label" allow_empty check
  local __v="$1" label="$2" empty="$3" check="$4" a b
  while true; do
    read -r -s -p "  $label: " a || true; echo
    if [[ -z "$a" && "$empty" == 1 ]]; then printf -v "$__v" '%s' ""; return; fi
    if ! "$check" "$a"; then continue; fi
    read -r -s -p "  repeat: " b || true; echo
    [[ "$a" == "$b" ]] && { printf -v "$__v" '%s' "$a"; return; }
    say "  ${Y}the passwords do not match${N}"
  done
}

root_ok() { [[ ${#1} -ge 8 ]] || { say "  ${Y}at least 8 characters${N}"; return 1; }; }
admin_ok() { # same rules as the web interface: 10+ chars, three classes
  local p="$1" n=0
  [[ ${#p} -ge 10 ]] || { say "  ${Y}at least 10 characters${N}"; return 1; }
  [[ "$p" =~ [a-z] ]] && n=$((n + 1)); [[ "$p" =~ [A-Z] ]] && n=$((n + 1))
  [[ "$p" =~ [0-9] ]] && n=$((n + 1)); [[ "$p" =~ [^a-zA-Z0-9] ]] && n=$((n + 1))
  (( n >= 3 )) || { say "  ${Y}mix three of: lowercase, uppercase, digits, symbols${N}"; return 1; }
}

cleanup() {
  sync
  umount -R "$T" 2>/dev/null || true
}

install_fr0ntier() {
  : >"$LOG"
  clear
  cat <<BANNER
${G}
   fr0ntier v${VER} - installer${N}
   Lightweight next-generation firewall · By dap (davidalvarezp.com)

   This copies fr0ntier to a disk of this machine. The network ports are
   detected at the first boot of the installed system.
BANNER
  [[ -d "$LIVE/etc" ]] || fail "this is not the fr0ntier installation medium ($LIVE not found)"

  # ------------------------------------------------------------ target disk
  local medium medium_disk disks=() i=1 line dev sel
  medium="$(findmnt -no SOURCE /run/live/medium 2>/dev/null || true)"
  medium_disk="$(lsblk -no PKNAME "$medium" 2>/dev/null | head -1)"
  [[ -n "$medium_disk" ]] || medium_disk="$(basename "${medium:-none}")"
  step "Disks"
  while read -r line; do
    dev="${line%% *}"
    [[ "$dev" == "/dev/$medium_disk" || "$dev" =~ ^/dev/(loop|sr|zram|ram) ]] && continue
    disks+=("$dev")
    printf '   %s%d)%s %s\n' "$B" "$i" "$N" "$line"
    i=$((i + 1))
  done < <(lsblk -dnpo NAME,SIZE,MODEL,TRAN -e 7,11 | sed 's/  */ /g')
  (( ${#disks[@]} > 0 )) || fail "no disk found to install on"
  ask sel "Disk to install fr0ntier on (number)" 1
  [[ "$sel" =~ ^[0-9]+$ ]] && (( sel >= 1 && sel <= ${#disks[@]} )) || fail "invalid choice"
  dev="${disks[$((sel - 1))]}"
  say ""
  say "  ${R}ALL DATA on $dev ($(lsblk -dno SIZE,MODEL "$dev" | sed 's/  */ /g')) WILL BE ERASED.${N}"
  local confirm
  ask confirm "Type 'erase' to continue" ""
  [[ "$confirm" == erase ]] || fail "cancelled"

  # ------------------------------------------------------------ settings
  step "Settings"
  local host root_pw admin_pw sshkey="" neth=0 preset lan="" p
  while true; do
    ask host "Hostname" fr0ntier
    [[ "$host" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] && break
    say "  ${Y}lowercase letters, digits and '-'${N}"
  done
  ask_password root_pw "Password of root (console)" 0 root_ok
  say "  SSH as root only accepts keys. Paste a public key (ssh-ed25519 AAAA...) or leave it empty"
  while true; do
    ask sshkey "SSH public key for root" ""
    [[ -z "$sshkey" || "$sshkey" =~ ^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\ [A-Za-z0-9+/=]+(\ [^[:cntrl:]]*)?$ ]] && break
    say "  ${Y}that does not look like an OpenSSH public key${N}"
  done
  say "  Web administrator 'admin' (empty = random password shown on the console at first boot)"
  ask_password admin_pw "Password of admin" 1 admin_ok
  for p in /sys/class/net/*; do
    [[ -e "$p/device" && ! -d "$p/wireless" && ! -d "$p/phy80211" ]] && neth=$((neth + 1))
  done
  say "  $neth ethernet port(s) found."
  say "    router  port1 = WAN (DHCP), port2 = LAN with DHCP and DNS (needs 2 ports)"
  say "    mgmt    a single port on DHCP; configure everything in the web interface"
  if (( neth >= 2 )); then ask preset "Initial setup" router; else ask preset "Initial setup" mgmt; fi
  case "$preset" in router|mgmt) ;; *) fail "unknown setup: $preset" ;; esac
  [[ "$preset" == router ]] && ask lan "LAN address" 192.168.10.1/24

  # ------------------------------------------------------------ partitions
  step "Installing on $dev"
  local pfx="$dev"
  [[ "$dev" =~ [0-9]$ ]] && pfx="${dev}p"
  cleanup
  say "   partitioning (GPT: BIOS boot, EFI system, root)"
  run wipefs -af "$dev"
  run sfdisk --wipe always --label gpt "$dev" <<SFDISK
size=1MiB, type=21686148-6449-6E6F-744E-656564454649, name=bios
size=512MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=efi
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=root
SFDISK
  try partx -u "$dev" || true
  udevadm settle
  for n in 2 3; do [[ -b "${pfx}$n" ]] || fail "partition ${pfx}$n did not appear"; done
  run mkfs.vfat -F 32 -n FR0NTIEREFI "${pfx}2"
  run mkfs.ext4 -F -q -L FR0NTIER_ROOT "${pfx}3"
  mkdir -p "$T"
  run mount "${pfx}3" "$T"

  say "   copying the system (about 1 GB)"
  cp -a "$LIVE/." "$T/" 2>>"$LOG" || fail "copy failed (see $LOG)"
  mkdir -p "$T/boot/efi"
  run mount "${pfx}2" "$T/boot/efi"
  for d in dev sys; do run mount --rbind "/$d" "$T/$d"; run mount --make-rslave "$T/$d"; done
  run mount -t proc proc "$T/proc"
  run mount -t tmpfs tmpfs "$T/run"

  say "   removing the live system parts"
  try chroot "$T" dpkg --purge live-boot live-boot-initramfs-tools || true
  rm -f "$T"/etc/systemd/system/*.service.d/fr0ntier-live.conf
  rmdir "$T"/etc/systemd/system/*.service.d 2>/dev/null || true
  rm -f "$T"/etc/systemd/system/multi-user.target.wants/fr0ntier-installer*.service "$T"/etc/systemd/system/fr0ntier-installer*.service

  say "   system settings"
  local uroot uefi
  uroot="$(blkid -s UUID -o value "${pfx}3")"
  uefi="$(blkid -s UUID -o value "${pfx}2")"
  cat >"$T/etc/fstab" <<FSTAB
# fr0ntier
UUID=$uroot  /          ext4  defaults,noatime,errors=remount-ro  0 1
UUID=$uefi   /boot/efi  vfat  umask=0077                          0 2
FSTAB
  printf '%s\n' "$host" >"$T/etc/hostname"
  sed -i "s/^127\.0\.1\.1.*/127.0.1.1\t$host/" "$T/etc/hosts"
  printf 'root:%s\n' "$root_pw" | chroot "$T" chpasswd || fail "cannot set the root password"
  (
    umask 077
    {
      echo "# written by the fr0ntier installer, read and deleted at the first boot"
      echo "PRESET=$preset"
      echo "HOSTNAME=$host"
      [[ -n "$lan" ]] && echo "LAN_ADDR=$lan"
      [[ -n "$admin_pw" ]] && echo "ADMIN_PASSWORD=$admin_pw"
      [[ -n "$sshkey" ]] && echo "SSH_KEY=$sshkey"
      echo "ROOT_PASSWORD_SET=1"
    } >"$T/etc/fr0ntier-setup.conf"
  )

  say "   boot loader (BIOS and UEFI)"
  try chroot "$T" update-initramfs -u -k all || fail "initramfs failed (see $LOG)"
  try chroot "$T" grub-install --target=i386-pc --recheck "$dev" || fail "BIOS boot loader failed (see $LOG)"
  try chroot "$T" grub-install --target=x86_64-efi --efi-directory=/boot/efi --boot-directory=/boot --removable --no-nvram ||
    fail "UEFI boot loader failed (see $LOG)"
  if [[ -d /sys/firmware/efi ]]; then
    # also register a boot entry in the firmware (not fatal: some firmwares refuse it)
    try chroot "$T" grub-install --target=x86_64-efi --efi-directory=/boot/efi --boot-directory=/boot --bootloader-id=fr0ntier || true
  fi
  try chroot "$T" update-grub || fail "grub configuration failed (see $LOG)"
  cp -f "$LOG" "$T/var/log/fr0ntier-install.log" 2>/dev/null || true
  cleanup

  step "fr0ntier v${VER} is installed on $dev"
  say ""
  say "  Remove the installation medium. At the first boot fr0ntier detects the"
  say "  network ports, creates the configuration and reboots once by itself."
  if [[ "$preset" == router ]]; then
    say "  Then connect a computer to ${B}port2${N} (LAN) and open ${B}https://${lan%/*}:8443${N}"
  else
    say "  The console shows the address of the web interface after the first boot."
  fi
  say ""
  read -r -p "  Press Enter to reboot " _ || true
  systemctl reboot
}

while true; do
  ( install_fr0ntier ) && exit 0
  cleanup
  say ""
  say "  The installation did not finish. Details: $LOG"
  read -r -p "  [Enter] start again · [s] shell · [p] power off: " a || a=""
  case "$a" in
    s|S) bash -l ;;
    p|P) systemctl poweroff ;;
  esac
done
