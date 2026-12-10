#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 40 - kernel modules, sysctl defaults, journald, watchdog, resolver.
step "System tuning"

mkdir -p /etc/modules-load.d /etc/modprobe.d /etc/sysctl.d
cat >/etc/modules-load.d/fr0ntier.conf <<'MOD'
# fr0ntier firewall
nf_conntrack
nfnetlink_log
nft_ct
nft_flow_offload
wireguard
MOD
# building an image (chroot): never touch the build machine's kernel
if [[ "$FR0NTIER_IMAGE" == 0 ]]; then
  for m in nf_conntrack nfnetlink_log nft_flow_offload wireguard; do try modprobe "$m"; done
fi
cat >/etc/modprobe.d/fr0ntier.conf <<'MOD'
# larger conntrack hash for routers
options nf_conntrack hashsize=16384
MOD
ok "kernel modules"

install -m 0644 "$FR0NTIER_SRC/packaging/misc/sysctl-base.conf" /etc/sysctl.d/80-fr0ntier-base.conf
if [[ "$FR0NTIER_IMAGE" == 0 ]]; then try sysctl --system; fi
ok "sysctl defaults"

mkdir -p /etc/systemd/journald.conf.d
journal_max="200M"
if [[ "$FR0NTIER_IS_PI" == 1 ]] || findmnt -no SOURCE / 2>/dev/null | grep -q mmcblk; then journal_max="64M"; fi
cat >/etc/systemd/journald.conf.d/fr0ntier.conf <<JRN
[Journal]
SystemMaxUse=${journal_max}
RuntimeMaxUse=48M
MaxRetentionSec=1month
JRN
if [[ "$FR0NTIER_IMAGE" == 0 ]]; then try systemctl restart systemd-journald; fi
ok "journald limited to ${journal_max}"

mkdir -p /etc/systemd/system.conf.d
cat >/etc/systemd/system.conf.d/fr0ntier-watchdog.conf <<'WDG'
[Manager]
# reboot automatically if the kernel hangs (Raspberry Pi hardware watchdog)
RuntimeWatchdogSec=30s
RebootWatchdogSec=2min
WDG
ok "hardware watchdog armed"

if [[ "$FR0NTIER_UPGRADE" == 0 ]]; then
  # fr0ntier serves DNS itself on :53 - free the port and point the host to it
  if systemctl is-enabled --quiet systemd-resolved.service 2>/dev/null; then
    remember_service systemd-resolved.service
    try systemctl disable --now systemd-resolved.service
  fi
  backup_file /etc/resolv.conf
  rm -f /etc/resolv.conf
  cat >/etc/resolv.conf <<'RES'
# Managed by fr0ntier: local resolver first, public fallback
nameserver 127.0.0.1
nameserver 9.9.9.9
options edns0 trust-ad timeout:2
RES
  ok "local resolver configured"
fi

# Debian security updates are installed automatically (never a reboot on its
# own: the web interface shows when one is needed). fr0ntier itself is
# updated from System > Updates.
if [[ -d /etc/apt/apt.conf.d ]]; then
  cat >/etc/apt/apt.conf.d/20auto-upgrades <<'APT'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
APT
  cat >/etc/apt/apt.conf.d/52fr0ntier-unattended <<'APT'
// fr0ntier: only Debian security updates are installed automatically
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Origins-Pattern {
  "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
};
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::SyslogEnable "true";
APT
  ok "automatic Debian security updates (unattended-upgrades)"
fi

if [[ -n "${FR0NTIER_TZ}" ]]; then try timedatectl set-timezone "$FR0NTIER_TZ"; fi
if [[ "$FR0NTIER_IMAGE" == 1 ]]; then try systemctl enable chrony; else try systemctl enable --now chrony; fi
