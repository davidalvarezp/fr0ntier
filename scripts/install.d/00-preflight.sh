#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 00 - pre-flight checks: OS, architecture, resources, existing installation.
step "Pre-flight checks"

. /etc/os-release 2>/dev/null || die "cannot read /etc/os-release"
FR0NTIER_ARCH="$(fr0ntier_arch)"
FR0NTIER_EDITION="$(fr0ntier_edition)"
export FR0NTIER_ARCH FR0NTIER_EDITION
info "system: ${PRETTY_NAME:-unknown} · $(uname -r) · ${FR0NTIER_ARCH}"

case "${VERSION_CODENAME:-}" in
  trixie) ok "Debian 13 (trixie) detected" ;;
  forky|sid) warn "Debian ${VERSION_CODENAME} is newer than the tested release - continuing" ;;
  bookworm) warn "Debian 12 is not officially supported (systemd/nftables too old for some features)"; confirm "Continue anyway?" n || exit 1 ;;
  *) [[ "${ID:-}" == "debian" || "${ID_LIKE:-}" == *debian* ]] || die "fr0ntier requires Debian 13 (trixie) or Raspberry Pi OS based on trixie"
     warn "untested Debian derivative: ${PRETTY_NAME}" ;;
esac

case "$FR0NTIER_ARCH" in
  arm64) ok "architecture arm64 - fr0ntier ARM edition" ;;
  amd64) ok "architecture x86-64 - fr0ntier x64 edition" ;;
  armv7) die "32-bit ARM is not supported: install the 64-bit (arm64) image of Debian / Raspberry Pi OS" ;;
  *) die "unsupported architecture: $FR0NTIER_ARCH (fr0ntier ships ARM/arm64 and x64/x86-64 editions)" ;;
esac

virt="$(systemd-detect-virt 2>/dev/null || true)"
if [[ -n "$virt" && "$virt" != none && "$FR0NTIER_IMAGE" == 0 ]]; then
  info "virtual machine detected ($virt): give it at least two virtual NICs (WAN + LAN) and use virtio drivers"
fi

if [[ "$FR0NTIER_IMAGE" == 1 ]]; then
  info "image build mode: services are enabled, not started; the network is configured at first boot"
else
  [[ -d /run/systemd/system ]] || die "systemd is required"
fi

mem_mb=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 ))
disk_mb=$(df -Pm / | awk 'NR==2 {print $4}')
info "memory ${mem_mb} MB · free disk ${disk_mb} MB"
(( mem_mb >= 700 )) || warn "less than 1 GB of RAM: keep DNS blocklists small and session tracking off"
(( disk_mb >= 1024 || FR0NTIER_IMAGE == 1 )) || die "at least 1 GB of free disk space is required"

model="$({ tr -d '\0' </proc/device-tree/model; } 2>/dev/null || true)"
export FR0NTIER_IS_PI="${FR0NTIER_IS_PI:-0}" # the Raspberry Pi image builder sets it
if [[ "$model" == *"Raspberry Pi"* ]]; then
  FR0NTIER_IS_PI=1
  ok "board: $model"
  [[ "$model" == *"Pi 3"* || "$model" == *"Zero 2"* ]] && warn "Raspberry Pi 3 / Zero 2: limited CPU and USB 2.0 networking - keep features lean; WireGuard is the lightest VPN"
else
  if [[ "$FR0NTIER_IS_PI" == 1 ]]; then info "board: Raspberry Pi (image build)"; else info "board: ${model:-generic}"; fi
fi

if [[ -f "$FR0NTIER_ETC/running.json" ]]; then
  if [[ "$FR0NTIER_UPGRADE" == 1 || "$FR0NTIER_REINIT" == 0 ]]; then
    FR0NTIER_UPGRADE=1
    ok "existing installation found: upgrade mode (configuration is kept)"
  fi
fi

if [[ "$FR0NTIER_SKIP_PKGS" == 0 && "$FR0NTIER_IMAGE" == 0 ]]; then
  if ! timeout 8 bash -c 'exec 3<>/dev/tcp/deb.debian.org/80' 2>/dev/null; then
    warn "cannot reach deb.debian.org - package installation may fail (use --skip-packages offline)"
  fi
fi
