#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 90 - summary and reboot.
step "Done"
if [[ "$FR0NTIER_IMAGE" == 1 ]]; then
  ok "fr0ntier v${FR0NTIER_VERSION} installed into the image"
  return 0
fi
url="https://${FR0NTIER_MGMT_IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}:8443"
if [[ "$FR0NTIER_UPGRADE" == 1 ]]; then
  ok "fr0ntier upgraded to v${FR0NTIER_VERSION}"
  echo "  Web UI: ${C_G}${url}${C_0}"
  return 0
fi
cat <<EOS

  ${C_G}fr0ntier v${FR0NTIER_VERSION} is installed.${C_0}

  After the reboot open:  ${C_B}${C_G}${url}${C_0}
  Username:               ${C_B}${FR0NTIER_ADMIN_USER}${C_0}
  Password:               ${C_B}${FR0NTIER_ADMIN_PASS}${C_0}   (saved in /root/fr0ntier-credentials.txt)

  Console tools:  fr0ntier cli · fr0ntier console (rescue menu) · fr0ntier passwd admin
  Documentation:  https://davidalvarezp.com/fr0ntier/docs/

  ${C_Y}A reboot is required${C_0}: ports get their fr0ntier names (port1, port2, wifi1…),
  networking moves to systemd-networkd and the firewall loads at boot.
  Every change you commit is protected by commit-confirmed + automatic rollback.

EOS
if [[ "$FR0NTIER_NO_REBOOT" == 0 ]] && confirm "Reboot now?" y; then
  info "rebooting…"
  sync; systemctl reboot
fi
