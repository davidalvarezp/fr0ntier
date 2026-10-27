#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# =============================================================================
#  Vixia uninstaller - removes Vixia and restores the previous networking.
#    sudo ./uninstall.sh            keep configuration and data
#    sudo ./uninstall.sh --purge    also delete /etc/vixia and /var/lib/vixia
#  Author: dap <mail@davidalvarezp.com> - AGPL-3.0-only
# =============================================================================
set -Euo pipefail
PURGE=0; YES=0
for a in "$@"; do
  case "$a" in
    --purge) PURGE=1 ;;
    -y|--yes) YES=1 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
BACKUP=/var/lib/vixia/install-backup

if [[ $YES -eq 0 && -t 0 ]]; then
  echo "This removes Vixia and restores the networking configuration saved at install time."
  echo "Remote sessions may drop while networking changes. A reboot is recommended afterwards."
  read -r -p "Continue? (y/N) " a; [[ "$a" =~ ^[Yy] ]] || exit 1
fi

echo "[·] stopping services"
for u in vixia.service vixia-dns.service vixia-dhcp.service; do systemctl disable --now "$u" 2>/dev/null || true; done
for u in $(systemctl list-units --all --plain --no-legend 'vixia-*@*' 2>/dev/null | awk '{print $1}'); do systemctl disable --now "$u" 2>/dev/null || true; done
systemctl disable vixia-firewall.service 2>/dev/null || true

echo "[·] removing firewall tables"
for t in vixia vixia_nat vixia_fp; do nft delete table inet "$t" 2>/dev/null || true; done

echo "[·] removing units and binary"
rm -f /etc/systemd/system/vixia*.service /usr/local/bin/vixia /usr/local/sbin/vixia /etc/update-motd.d/90-vixia
rm -f /etc/systemd/network/*-vixia-* /etc/sysctl.d/80-vixia-base.conf /etc/sysctl.d/90-vixia.conf /etc/modules-load.d/vixia.conf /etc/modprobe.d/vixia.conf
rm -f /etc/systemd/journald.conf.d/vixia.conf /etc/systemd/system.conf.d/vixia-watchdog.conf /etc/chrony/sources.d/vixia.sources /etc/chrony/conf.d/vixia.conf
rm -f /etc/swanctl/conf.d/vixia.conf /etc/ssh/sshd_config.d/90-vixia.conf /etc/udev/rules.d/90-vixia-cpufreq.rules
systemctl daemon-reload

if [[ -d "$BACKUP" ]]; then
  echo "[·] restoring files saved at install time"
  (cd "$BACKUP" && find . -type f ! -name services-enabled -print0 | while IFS= read -r -d '' f; do
    dst="/${f#./}"; mkdir -p "$(dirname "$dst")"; cp -a "$f" "$dst" && echo "    restored $dst"; done)
  if [[ -f "$BACKUP/services-enabled" ]]; then
    while read -r u; do systemctl enable "$u" 2>/dev/null && echo "    re-enabled $u"; done <"$BACKUP/services-enabled"
  fi
fi

if [[ $PURGE -eq 1 ]]; then
  echo "[·] purging configuration and data"
  rm -rf /etc/vixia /var/lib/vixia /usr/share/vixia /root/vixia-credentials.txt
  userdel vixia-dns 2>/dev/null || true
else
  echo "[i] configuration kept in /etc/vixia and /var/lib/vixia (use --purge to delete)"
fi
echo "[✓] Vixia removed. Reboot to return to the previous network setup: systemctl reboot"
