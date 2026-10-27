#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# 90 - summary and reboot.
step "Done"
url="https://${VIXIA_MGMT_IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}:8443"
if [[ "$VIXIA_UPGRADE" == 1 ]]; then
  ok "Vixia upgraded to v${VIXIA_VERSION}"
  echo "  Web UI: ${C_G}${url}${C_0}"
  return 0
fi
cat <<EOS

  ${C_G}Vixia v${VIXIA_VERSION} is installed.${C_0}

  After the reboot open:  ${C_B}${C_G}${url}${C_0}
  Username:               ${C_B}${VIXIA_ADMIN_USER}${C_0}
  Password:               ${C_B}${VIXIA_ADMIN_PASS}${C_0}   (saved in /root/vixia-credentials.txt)

  Console tools:  vixia cli · vixia console (rescue menu) · vixia passwd admin
  Documentation:  https://davidalvarezp.github.io/vixia/

  ${C_Y}A reboot is required${C_0}: ports get their Vixia names (port1, port2, wifi1…),
  networking moves to systemd-networkd and the firewall loads at boot.
  Every change you commit is protected by commit-confirmed + automatic rollback.

EOS
if [[ "$VIXIA_NO_REBOOT" == 0 ]] && confirm "Reboot now?" y; then
  info "rebooting…"
  sync; systemctl reboot
fi
