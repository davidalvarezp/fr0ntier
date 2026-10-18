#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# Vixia login banner
ver="$(cat /usr/share/vixia/VERSION 2>/dev/null)"
ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
state="$(systemctl is-active vixia 2>/dev/null)"
printf '\n  \033[1;32mVIXIA\033[0m firewall %s | By dap (https://davidalvarezp.com)  ·  daemon: %s\n' "$ver" "$state"
printf '  Web UI: https://%s:8443   ·   CLI: vixia cli   ·   rescue: vixia console\n\n' "$ip"
