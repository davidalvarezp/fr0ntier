#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 20 - service user and directory layout.
step "Users and directories"

if ! id fr0ntier-dns >/dev/null 2>&1; then
  run useradd --system --no-create-home --home-dir /var/lib/fr0ntier/dns --shell /usr/sbin/nologin fr0ntier-dns
  ok "created system user fr0ntier-dns"
fi
install -d -m 0750 "$FR0NTIER_ETC" "$FR0NTIER_ETC/versions" "$FR0NTIER_ETC/tls" "$FR0NTIER_ETC/wireguard" "$FR0NTIER_ETC/openvpn" "$FR0NTIER_ETC/hostapd" "$FR0NTIER_ETC/wpa"
chgrp fr0ntier-dns "$FR0NTIER_ETC"
install -d -m 0750 "$FR0NTIER_STATE" "$FR0NTIER_STATE/tsdb" "$FR0NTIER_STATE/logs" "$FR0NTIER_STATE/pki" "$FR0NTIER_STATE/backups"
install -d -m 0755 "$FR0NTIER_STATE/dhcp"
chmod 0751 "$FR0NTIER_STATE"
install -d -m 0750 -o fr0ntier-dns -g fr0ntier-dns "$FR0NTIER_STATE/dns" "$FR0NTIER_STATE/logs/dns"
chmod 0751 "$FR0NTIER_STATE/logs"
install -d -m 0755 /usr/share/fr0ntier
if getent group systemd-network >/dev/null; then
  chgrp systemd-network "$FR0NTIER_ETC/wireguard"
  chmod 0750 "$FR0NTIER_ETC/wireguard"
  chmod o+x "$FR0NTIER_ETC"
fi
ok "directory layout ready"
