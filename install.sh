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

usage() {
  cat <<EOF
Usage: sudo ./install.sh [options]

Install / upgrade
  -y, --yes                 non-interactive, accept defaults
      --upgrade             upgrade binary, units and docs only (keep configuration)
      --from-source         build the binary locally with Go instead of downloading a release
      --binary PATH         install a pre-built vixia binary
      --skip-packages       do not install Debian packages (offline / already present)

Initial configuration (first install only)
      --preset NAME         mgmt (default) | router | wifi-lan | wg-wan
      --mgmt-if IFACE       kernel interface used for management (default: interface of the default route)
      --lan-addr CIDR       LAN address for router presets (default 192.168.10.1/24)
      --hostname NAME       hostname (default: vixia)
      --timezone TZ         time zone (default: current system time zone)
      --admin-password PW   first admin password (default: random)
      --reinit              overwrite an existing configuration

Other
      --no-reboot           do not offer to reboot at the end
  -h, --help                this help

Presets
  mgmt      keep the current addressing, only management access (safe default)
  router    1st NIC = WAN (DHCP), 2nd NIC = LAN 192.168.10.1/24 with DHCP + DNS
  wifi-lan  ethernet = WAN (DHCP), onboard Wi-Fi = LAN access point
  wg-wan    single ethernet = LAN, a WireGuard tunnel to a VPS becomes the WAN
EOF
}

export VIXIA_YES=0 VIXIA_UPGRADE=0 VIXIA_FROM_SOURCE=0 VIXIA_SKIP_PKGS=0 VIXIA_REINIT=0 VIXIA_NO_REBOOT=0
export VIXIA_PRESET="" VIXIA_MGMT_IF="" VIXIA_LAN_ADDR="192.168.10.1/24" VIXIA_HOSTNAME="" VIXIA_TZ="" VIXIA_ADMIN_PW="" VIXIA_BINARY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes) VIXIA_YES=1 ;;
    --upgrade) VIXIA_UPGRADE=1 ;;
    --from-source) VIXIA_FROM_SOURCE=1 ;;
    --binary) VIXIA_BINARY="$2"; shift ;;
    --skip-packages) VIXIA_SKIP_PKGS=1 ;;
    --preset) VIXIA_PRESET="$2"; shift ;;
    --mgmt-if) VIXIA_MGMT_IF="$2"; shift ;;
    --lan-addr) VIXIA_LAN_ADDR="$2"; shift ;;
    --hostname) VIXIA_HOSTNAME="$2"; shift ;;
    --timezone) VIXIA_TZ="$2"; shift ;;
    --admin-password) VIXIA_ADMIN_PW="$2"; shift ;;
    --reinit) VIXIA_REINIT=1 ;;
    --no-reboot) VIXIA_NO_REBOOT=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

[[ $EUID -eq 0 ]] || die "run as root: sudo ./install.sh"
mkdir -p "$(dirname "$VIXIA_LOG")"
: >"$VIXIA_LOG"
chmod 600 "$VIXIA_LOG"

banner
info "installation log: $VIXIA_LOG"
trap 'die "installation aborted at line $LINENO (see $VIXIA_LOG)"' ERR

for module in "$VIXIA_SRC"/scripts/install.d/[0-9][0-9]-*.sh; do
  # shellcheck source=/dev/null
  source "$module"
done

trap - ERR
