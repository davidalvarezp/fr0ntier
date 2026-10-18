#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# =============================================================================
#  Vixia - lightweight next-generation firewall for ARM
#  Installer: turns a Debian 13 (trixie) system into a Vixia firewall.
#
#    git clone https://github.com/davidalvarezp/vixia.git
#    cd vixia && sudo ./install.sh
#
#  Author : dap <mail@davidalvarezp.com> - https://davidalvarezp.com
#  License: AGPL-3.0-only
# =============================================================================
set -Eeuo pipefail
umask 022

VIXIA_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export VIXIA_SRC
VIXIA_VERSION="$(tr -d '[:space:]' <"$VIXIA_SRC/VERSION" 2>/dev/null || echo dev)"
export VIXIA_VERSION
# shellcheck source=scripts/lib/common.sh
source "$VIXIA_SRC/scripts/lib/common.sh"
