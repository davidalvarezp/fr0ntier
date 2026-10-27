#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# 60 - systemd units, CLI helpers, MOTD.
step "Services"

install -m 0644 "$VIXIA_SRC"/packaging/systemd/*.service /etc/systemd/system/
install -m 0644 "$VIXIA_SRC/packaging/nftables/failsafe.nft" /usr/share/vixia/failsafe.nft
install -m 0755 "$VIXIA_SRC/packaging/misc/motd.sh" /etc/update-motd.d/90-vixia 2>/dev/null || true
install -m 0755 "$VIXIA_SRC/uninstall.sh" /usr/share/vixia/uninstall.sh
cp -f "$VIXIA_SRC/VERSION" /usr/share/vixia/VERSION
install -m 0644 "$VIXIA_SRC/LICENSE" "$VIXIA_SRC/NOTICE" /usr/share/vixia/
run systemctl daemon-reload
for u in vixia-firewall.service systemd-networkd.service vixia-dns.service vixia.service; do run systemctl enable "$u"; done
ok "units installed and enabled"

if [[ "$VIXIA_UPGRADE" == 1 ]]; then
  info "restarting Vixia services"
  try systemctl restart vixia-dns
  run systemctl restart vixia
  sleep 2
  systemctl is-active --quiet vixia && ok "vixia is running" || warn "vixia did not start: journalctl -u vixia"
fi
