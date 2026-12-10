#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 10 - Debian packages: only base Linux / open-source components.
step "Installing system packages"

PKGS=(
  nftables iproute2 iputils-ping traceroute tcpdump conntrack ethtool iw
  dnsmasq-base wireguard-tools openvpn strongswan-swanctl charon-systemd
  hostapd wpasupplicant chrony ca-certificates curl smartmontools
  nginx dehydrated
  openssh-server kmod procps less nano
  openssl unattended-upgrades
)
if [[ "$FR0NTIER_SKIP_PKGS" == 1 ]]; then
  warn "skipping package installation (--skip-packages)"
else
  export DEBIAN_FRONTEND=noninteractive
  run apt-get update -q
  # systemd-networkd is a separate package on recent Debian releases
  for p in systemd-networkd nvme-cli; do
    apt-cache show "$p" >/dev/null 2>&1 && PKGS+=("$p")
  done
  info "installing: ${PKGS[*]}"
  run apt-get install -y -q --no-install-recommends "${PKGS[@]}"
  ok "packages installed"
fi

# Services shipped by those packages are driven by fr0ntier's own units.
for svc in hostapd.service openvpn.service dnsmasq.service wpa_supplicant.service nginx.service; do
  if systemctl list-unit-files "$svc" >/dev/null 2>&1; then
    remember_service "$svc"
    try systemctl disable --now "$svc"
  fi
done
for b in nft ip tcpdump conntrack wg; do
  has "$b" || warn "required tool '$b' is missing"
done
