#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# 20 - service user and directory layout.
step "Users and directories"

if ! id vixia-dns >/dev/null 2>&1; then
  run useradd --system --no-create-home --home-dir /var/lib/vixia/dns --shell /usr/sbin/nologin vixia-dns
  ok "created system user vixia-dns"
fi
install -d -m 0750 "$VIXIA_ETC" "$VIXIA_ETC/versions" "$VIXIA_ETC/tls" "$VIXIA_ETC/wireguard" "$VIXIA_ETC/openvpn" "$VIXIA_ETC/hostapd" "$VIXIA_ETC/wpa"
chgrp vixia-dns "$VIXIA_ETC"
install -d -m 0750 "$VIXIA_STATE" "$VIXIA_STATE/tsdb" "$VIXIA_STATE/logs" "$VIXIA_STATE/pki" "$VIXIA_STATE/backups"
install -d -m 0755 "$VIXIA_STATE/dhcp"
chmod 0751 "$VIXIA_STATE"
install -d -m 0750 -o vixia-dns -g vixia-dns "$VIXIA_STATE/dns" "$VIXIA_STATE/logs/dns"
chmod 0751 "$VIXIA_STATE/logs"
install -d -m 0755 /usr/share/vixia
if getent group systemd-network >/dev/null; then
  chgrp systemd-network "$VIXIA_ETC/wireguard"
  chmod 0750 "$VIXIA_ETC/wireguard"
  chmod o+x "$VIXIA_ETC"
fi
ok "directory layout ready"
