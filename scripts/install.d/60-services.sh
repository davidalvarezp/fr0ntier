#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 60 - systemd units, CLI helpers, MOTD.
step "Services"

install -m 0644 "$FR0NTIER_SRC"/packaging/systemd/*.service /etc/systemd/system/
install -m 0644 "$FR0NTIER_SRC/packaging/nftables/failsafe.nft" /usr/share/fr0ntier/failsafe.nft
install -m 0755 "$FR0NTIER_SRC/packaging/misc/motd.sh" /etc/update-motd.d/90-fr0ntier 2>/dev/null || true
install -m 0755 "$FR0NTIER_SRC/uninstall.sh" /usr/share/fr0ntier/uninstall.sh
cp -f "$FR0NTIER_SRC/VERSION" /usr/share/fr0ntier/VERSION
install -m 0644 "$FR0NTIER_SRC/LICENSE" "$FR0NTIER_SRC/NOTICE" /usr/share/fr0ntier/
run systemctl daemon-reload
for u in fr0ntier-firewall.service systemd-networkd.service fr0ntier-dns.service fr0ntier.service; do run systemctl enable "$u"; done
ok "units installed and enabled"

if [[ "$FR0NTIER_UPGRADE" == 1 ]]; then
  info "restarting fr0ntier services"
  try systemctl restart fr0ntier-dns
  run systemctl restart fr0ntier
  sleep 2
  systemctl is-active --quiet fr0ntier && ok "fr0ntier is running" || warn "fr0ntier did not start: journalctl -u fr0ntier"
fi
