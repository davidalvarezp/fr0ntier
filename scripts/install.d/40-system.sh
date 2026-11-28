#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 40 - kernel modules, sysctl defaults, journald, watchdog, resolver.
step "System tuning"

cat >/etc/modules-load.d/fr0ntier.conf <<'MOD'
# fr0ntier firewall
nf_conntrack
nfnetlink_log
nft_ct
nft_flow_offload
wireguard
MOD
for m in nf_conntrack nfnetlink_log nft_flow_offload wireguard; do try modprobe "$m"; done
cat >/etc/modprobe.d/fr0ntier.conf <<'MOD'
# larger conntrack hash for routers
options nf_conntrack hashsize=16384
MOD
ok "kernel modules"

install -m 0644 "$FR0NTIER_SRC/packaging/misc/sysctl-base.conf" /etc/sysctl.d/80-fr0ntier-base.conf
try sysctl --system
ok "sysctl defaults"

mkdir -p /etc/systemd/journald.conf.d
journal_max="200M"
if findmnt -no SOURCE / | grep -q mmcblk; then journal_max="64M"; fi
cat >/etc/systemd/journald.conf.d/fr0ntier.conf <<JRN
[Journal]
SystemMaxUse=${journal_max}
RuntimeMaxUse=48M
MaxRetentionSec=1month
JRN
try systemctl restart systemd-journald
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

if [[ -n "${FR0NTIER_TZ}" ]]; then try timedatectl set-timezone "$FR0NTIER_TZ"; fi
try systemctl enable --now chrony
