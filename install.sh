#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# =============================================================================
#  fr0ntier - lightweight next-generation firewall (ARM and x64 editions)
#  Installer: turns a Debian 13 (trixie) system into a fr0ntier firewall.
#
#    git clone https://github.com/davidalvarezp/fr0ntier.git
#    cd fr0ntier && sudo ./install.sh
#
#  Author : dap <mail@davidalvarezp.com> - https://davidalvarezp.com
#  License: AGPL-3.0-only
# =============================================================================
set -Eeuo pipefail
umask 022

FR0NTIER_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export FR0NTIER_SRC
FR0NTIER_VERSION="$(tr -d '[:space:]' <"$FR0NTIER_SRC/VERSION" 2>/dev/null || echo dev)"
export FR0NTIER_VERSION
# shellcheck source=scripts/lib/common.sh
source "$FR0NTIER_SRC/scripts/lib/common.sh"

usage() {
  cat <<EOF
Usage: sudo ./install.sh [options]

Install / upgrade
  -y, --yes                 non-interactive, accept defaults
      --upgrade             upgrade binary, units and docs only (keep configuration)
      --from-source         build the binary locally with Go instead of downloading a release
      --binary PATH         install a pre-built fr0ntier binary
      --skip-packages       do not install Debian packages (offline / already present)

Initial configuration (first install only)
      --preset NAME         mgmt (default) | router | wifi-lan | wg-wan
      --mgmt-if IFACE       kernel interface used for management (default: interface of the default route)
      --lan-addr CIDR       LAN address for router presets (default 192.168.10.1/24)
      --hostname NAME       hostname (default: fr0ntier)
      --timezone TZ         time zone (default: current system time zone)
      --admin-password PW   first admin password (default: random)
      --reinit              overwrite an existing configuration

Other
      --no-reboot           do not offer to reboot at the end
      --image               build mode for the installation images (run inside the image
                            chroot: no services are started, the network is set up at first boot)
  -h, --help                this help

Presets
  mgmt      keep the current addressing, only management access (safe default)
  router    1st NIC = WAN (DHCP), 2nd NIC = LAN 192.168.10.1/24 with DHCP + DNS
  wifi-lan  ethernet = WAN (DHCP), onboard Wi-Fi = LAN access point
  wg-wan    single ethernet = LAN, a WireGuard tunnel to a VPS becomes the WAN
EOF
}

export FR0NTIER_YES=0 FR0NTIER_UPGRADE=0 FR0NTIER_FROM_SOURCE=0 FR0NTIER_SKIP_PKGS=0 FR0NTIER_REINIT=0 FR0NTIER_NO_REBOOT=0 FR0NTIER_IMAGE=0
export FR0NTIER_PRESET="" FR0NTIER_MGMT_IF="" FR0NTIER_LAN_ADDR="192.168.10.1/24" FR0NTIER_HOSTNAME="" FR0NTIER_TZ="" FR0NTIER_ADMIN_PW="" FR0NTIER_BINARY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes) FR0NTIER_YES=1 ;;
    --upgrade) FR0NTIER_UPGRADE=1 ;;
    --from-source) FR0NTIER_FROM_SOURCE=1 ;;
    --binary) FR0NTIER_BINARY="$2"; shift ;;
    --skip-packages) FR0NTIER_SKIP_PKGS=1 ;;
    --preset) FR0NTIER_PRESET="$2"; shift ;;
    --mgmt-if) FR0NTIER_MGMT_IF="$2"; shift ;;
    --lan-addr) FR0NTIER_LAN_ADDR="$2"; shift ;;
    --hostname) FR0NTIER_HOSTNAME="$2"; shift ;;
    --timezone) FR0NTIER_TZ="$2"; shift ;;
    --admin-password) FR0NTIER_ADMIN_PW="$2"; shift ;;
    --reinit) FR0NTIER_REINIT=1 ;;
    --no-reboot) FR0NTIER_NO_REBOOT=1 ;;
    --image) FR0NTIER_IMAGE=1; FR0NTIER_YES=1; FR0NTIER_SKIP_PKGS=1; FR0NTIER_NO_REBOOT=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

[[ $EUID -eq 0 ]] || die "run as root: sudo ./install.sh"
mkdir -p "$(dirname "$FR0NTIER_LOG")"
: >"$FR0NTIER_LOG"
chmod 600 "$FR0NTIER_LOG"

banner
info "installation log: $FR0NTIER_LOG"
trap 'die "installation aborted at line $LINENO (see $FR0NTIER_LOG)"' ERR

for module in "$FR0NTIER_SRC"/scripts/install.d/[0-9][0-9]-*.sh; do
  # shellcheck source=/dev/null
  source "$module"
done

trap - ERR
