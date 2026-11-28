#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# 40 - kernel modules, sysctl defaults, journald, watchdog, resolver.
step "System tuning"

cat >/etc/modules-load.d/vixia.conf <<'MOD'
# Vixia firewall
nf_conntrack
nfnetlink_log
nft_ct
nft_flow_offload
wireguard
MOD
for m in nf_conntrack nfnetlink_log nft_flow_offload wireguard; do try modprobe "$m"; done
cat >/etc/modprobe.d/vixia.conf <<'MOD'
# larger conntrack hash for routers
options nf_conntrack hashsize=16384
MOD
ok "kernel modules"

install -m 0644 "$VIXIA_SRC/packaging/misc/sysctl-base.conf" /etc/sysctl.d/80-vixia-base.conf
try sysctl --system
ok "sysctl defaults"

mkdir -p /etc/systemd/journald.conf.d
journal_max="200M"
if findmnt -no SOURCE / | grep -q mmcblk; then journal_max="64M"; fi
cat >/etc/systemd/journald.conf.d/vixia.conf <<JRN
[Journal]
SystemMaxUse=${journal_max}
RuntimeMaxUse=48M
MaxRetentionSec=1month
JRN
try systemctl restart systemd-journald
ok "journald limited to ${journal_max}"

mkdir -p /etc/systemd/system.conf.d
cat >/etc/systemd/system.conf.d/vixia-watchdog.conf <<'WDG'
[Manager]
# reboot automatically if the kernel hangs (Raspberry Pi hardware watchdog)
RuntimeWatchdogSec=30s
RebootWatchdogSec=2min
WDG
ok "hardware watchdog armed"

if [[ "$VIXIA_UPGRADE" == 0 ]]; then
  # Vixia serves DNS itself on :53 - free the port and point the host to it
  if systemctl is-enabled --quiet systemd-resolved.service 2>/dev/null; then
    remember_service systemd-resolved.service
    try systemctl disable --now systemd-resolved.service
  fi
  backup_file /etc/resolv.conf
  rm -f /etc/resolv.conf
  cat >/etc/resolv.conf <<'RES'
# Managed by Vixia: local resolver first, public fallback
nameserver 127.0.0.1
nameserver 9.9.9.9
options edns0 trust-ad timeout:2
RES
  ok "local resolver configured"
fi

if [[ -n "${VIXIA_TZ}" ]]; then try timedatectl set-timezone "$VIXIA_TZ"; fi
try systemctl enable --now chrony
