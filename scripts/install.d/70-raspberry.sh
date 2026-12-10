#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 70 - Raspberry Pi specific tuning.
[[ "$FR0NTIER_IS_PI" == 1 ]] || return 0
step "Raspberry Pi tuning"

if findmnt -no SOURCE / | grep -q mmcblk; then
  warn "root filesystem on SD card: consider an SSD/NVMe for long metric retention"
  if ! grep -qE '\s/\s.*noatime' /etc/fstab; then
    backup_file /etc/fstab
    sed -i -E 's#^(\S+\s+/\s+\S+\s+)(defaults)#\1defaults,noatime#' /etc/fstab && ok "noatime enabled on / (fewer SD writes)"
  fi
fi
for cfg in /boot/firmware/config.txt /boot/config.txt; do
  [[ -f "$cfg" ]] || continue
  if ! grep -q '^dtparam=watchdog=on' "$cfg"; then
    backup_file "$cfg"; echo 'dtparam=watchdog=on' >>"$cfg"; ok "hardware watchdog enabled in $(basename "$cfg")"
  fi
  break
done
if [[ -w /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor || "$FR0NTIER_IMAGE" == 1 ]]; then
  echo 'ACTION=="add", SUBSYSTEM=="cpu", ATTR{cpufreq/scaling_governor}="schedutil"' >/etc/udev/rules.d/90-fr0ntier-cpufreq.rules
  ok "CPU governor: schedutil"
fi
