#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# =============================================================================
#  fr0ntier uninstaller - removes fr0ntier and restores the previous networking.
#    sudo ./uninstall.sh            keep configuration and data
#    sudo ./uninstall.sh --purge    also delete /etc/fr0ntier and /var/lib/fr0ntier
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
BACKUP=/var/lib/fr0ntier/install-backup

if [[ $YES -eq 0 && -t 0 ]]; then
  echo "This removes fr0ntier and restores the networking configuration saved at install time."
  echo "Remote sessions may drop while networking changes. A reboot is recommended afterwards."
  read -r -p "Continue? (y/N) " a; [[ "$a" =~ ^[Yy] ]] || exit 1
fi

echo "[·] stopping services"
for u in fr0ntier.service fr0ntier-dns.service fr0ntier-dhcp.service fr0ntier-proxy.service fr0ntier-acme.timer fr0ntier-acme.service fr0ntier-firstboot.service; do systemctl disable --now "$u" 2>/dev/null || true; done
for u in $(systemctl list-units --all --plain --no-legend 'fr0ntier-*@*' 2>/dev/null | awk '{print $1}'); do systemctl disable --now "$u" 2>/dev/null || true; done
systemctl disable fr0ntier-firewall.service 2>/dev/null || true

echo "[·] removing firewall tables"
for t in fr0ntier fr0ntier_nat fr0ntier_fp; do nft delete table inet "$t" 2>/dev/null || true; done

echo "[·] removing units and binary"
rm -f /etc/systemd/system/fr0ntier*.service /etc/systemd/system/fr0ntier*.timer /usr/lib/fr0ntier/acme-hook.sh /usr/local/bin/fr0ntier /usr/local/sbin/fr0ntier /etc/update-motd.d/90-fr0ntier
rm -f /etc/systemd/network/*-fr0ntier-* /etc/sysctl.d/80-fr0ntier-base.conf /etc/sysctl.d/90-fr0ntier.conf /etc/modules-load.d/fr0ntier.conf /etc/modprobe.d/fr0ntier.conf
rm -f /etc/systemd/journald.conf.d/fr0ntier.conf /etc/systemd/system.conf.d/fr0ntier-watchdog.conf /etc/chrony/sources.d/fr0ntier.sources /etc/chrony/conf.d/fr0ntier.conf
rm -f /etc/swanctl/conf.d/fr0ntier.conf /etc/ssh/sshd_config.d/90-fr0ntier.conf /etc/udev/rules.d/90-fr0ntier-cpufreq.rules
rm -f /etc/apt/apt.conf.d/52fr0ntier-unattended /usr/lib/fr0ntier/firstboot.sh /usr/lib/fr0ntier/install-to-disk.sh /etc/issue.d/fr0ntier.issue
rm -rf /usr/share/fr0ntier/installer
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
  rm -rf /etc/fr0ntier /var/lib/fr0ntier /usr/share/fr0ntier /root/fr0ntier-credentials.txt
  userdel fr0ntier-dns 2>/dev/null || true
else
  echo "[i] configuration kept in /etc/fr0ntier and /var/lib/fr0ntier (use --purge to delete)"
fi
echo "[✓] fr0ntier removed. Reboot to return to the previous network setup: systemctl reboot"
