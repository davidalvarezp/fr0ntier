#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# fr0ntier login banner
ver="$(cat /usr/share/fr0ntier/VERSION 2>/dev/null)"
ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
state="$(systemctl is-active fr0ntier 2>/dev/null)"
printf '\n  \033[1;32mFR0NTIER\033[0m firewall %s | By dap (davidalvarezp.com)  ·  daemon: %s\n' "$ver" "$state"
printf '  Web UI: https://%s:8443   ·   CLI: fr0ntier cli   ·   rescue: fr0ntier console\n\n' "$ip"
