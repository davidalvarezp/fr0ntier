#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# 50 - detect network hardware, name ports and create the first configuration.
[[ "$VIXIA_UPGRADE" == 1 ]] && return 0
step "Network detection"

# Physical NICs sorted: on-board first, USB adapters after (stable order).
declare -a ETH=() WLAN=()
for p in /sys/class/net/*; do
  n="$(basename "$p")"
  [[ -e "$p/device" ]] || continue
  path="$(readlink -f "$p/device")"
  if [[ -d "$p/wireless" || -d "$p/phy80211" ]]; then WLAN+=("$path|$n"); else ETH+=("$path|$n"); fi
done
mapfile -t ETH < <(printf '%s\n' "${ETH[@]}" | awk -F'|' '{print (index($1,"usb")?1:0) "|" $0}' | sort | cut -d'|' -f2-)
mapfile -t WLAN < <(printf '%s\n' "${WLAN[@]}" | sort)
[[ ${#ETH[@]} -gt 0 && -n "${ETH[0]}" ]] || [[ ${#WLAN[@]} -gt 0 && -n "${WLAN[0]}" ]] || die "no network interface detected"

def_if="$(ip -o route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
[[ -n "$VIXIA_MGMT_IF" ]] && def_if="$VIXIA_MGMT_IF"
nics="" ; mgmt_name="" ; i=1 ; w=1
printf '\n  %-10s %-10s %-19s %s\n' "KERNEL" "VIXIA" "MAC" "BUS"
for e in "${ETH[@]}"; do
  [[ -n "$e" ]] || continue
  k="${e##*|}"; mac="$(cat "/sys/class/net/$k/address")"; name="port$i"; i=$((i+1))
  bus="$([[ "${e%%|*}" == *usb* ]] && echo usb || echo onboard)"
  printf '  %-10s %-10s %-19s %s\n' "$k" "$name" "$mac" "$bus"
  nics+="${nics:+,}${name}=${mac}"
  [[ "$k" == "$def_if" ]] && mgmt_name="$name"
done
for e in "${WLAN[@]}"; do
  [[ -n "$e" ]] || continue
  k="${e##*|}"; mac="$(cat "/sys/class/net/$k/address")"; name="wifi$w"; w=$((w+1))
  printf '  %-10s %-10s %-19s %s\n' "$k" "$name" "$mac" "wifi"
  nics+="${nics:+,}${name}=${mac}:wifi"
  [[ "$k" == "$def_if" ]] && mgmt_name="$name"
done
echo
[[ -n "$mgmt_name" ]] || mgmt_name="port1"

# Current addressing of the management interface (kept so you never lose access).
mgmt_mode="dhcp"; mgmt_addr=""; mgmt_gw=""
if [[ -n "$def_if" ]]; then
  if ip -o -4 addr show dev "$def_if" | grep -q ' dynamic'; then
    mgmt_mode="dhcp"
  else
    mgmt_addr="$(ip -o -4 addr show dev "$def_if" | awk '{print $4; exit}')"
    mgmt_gw="$(ip -o route show default dev "$def_if" | awk '{print $3; exit}')"
    [[ -n "$mgmt_addr" ]] && mgmt_mode="static"
  fi
fi
cur_ip="$(ip -o -4 addr show dev "${def_if:-lo}" 2>/dev/null | awk '{print $4; exit}' | cut -d/ -f1)"
export VIXIA_MGMT_IP="${cur_ip:-<firewall-ip>}"
info "management: ${def_if:-?} → ${mgmt_name} (${mgmt_mode}${mgmt_addr:+ $mgmt_addr})"

if [[ -z "$VIXIA_PRESET" ]]; then
  echo "  Presets:"
  echo "    mgmt      keep current addressing, management access only (safe, configure the rest in the web UI)"
  echo "    router    port1 = WAN (DHCP) · port2 = LAN ${VIXIA_LAN_ADDR} with DHCP/DNS"
  echo "    wifi-lan  ethernet = WAN (DHCP) · Wi-Fi = LAN access point"
  echo "    wg-wan    ethernet = LAN · WireGuard tunnel to a VPS = WAN"
  ask VIXIA_PRESET "Initial preset" "mgmt"
fi
case "$VIXIA_PRESET" in mgmt|router|wifi-lan|wg-wan) ;; *) die "unknown preset: $VIXIA_PRESET" ;; esac
if [[ "$VIXIA_PRESET" == "router" && "$mgmt_name" != "port1" ]]; then
  warn "router preset uses the management interface ($mgmt_name) as WAN"
fi
[[ -n "$VIXIA_HOSTNAME" ]] || ask VIXIA_HOSTNAME "Hostname" "vixia"
[[ -n "$VIXIA_TZ" ]] || VIXIA_TZ="$(timedatectl show -p Timezone --value 2>/dev/null || echo UTC)"

args=(init --preset "$VIXIA_PRESET" --nics "$nics" --mgmt-if "$mgmt_name" --mgmt-mode "$mgmt_mode"
      --lan-addr "$VIXIA_LAN_ADDR" --hostname "$VIXIA_HOSTNAME" --timezone "$VIXIA_TZ" --json)
[[ "$mgmt_mode" == "static" ]] && args+=(--mgmt-addr "$mgmt_addr" --mgmt-gw "$mgmt_gw")
[[ -n "$VIXIA_ADMIN_PW" ]] && args+=(--admin-password "$VIXIA_ADMIN_PW")
[[ "$VIXIA_REINIT" == 1 ]] && args+=(--force)
out="$("$VIXIA_BIN" "${args[@]}")" || die "vixia init failed: $out"
VIXIA_ADMIN_USER="$(sed -n 's/.*"user":"\([^"]*\)".*/\1/p' <<<"$out")"
VIXIA_ADMIN_PASS="$(sed -n 's/.*"password":"\([^"]*\)".*/\1/p' <<<"$out")"
export VIXIA_ADMIN_USER VIXIA_ADMIN_PASS
umask 077
printf 'Vixia web UI: https://%s:8443\nuser: %s\npassword: %s\n(change it at first login, then delete this file)\n' "$VIXIA_MGMT_IP" "$VIXIA_ADMIN_USER" "$VIXIA_ADMIN_PASS" >/root/vixia-credentials.txt
umask 022
ok "initial configuration created (preset ${VIXIA_PRESET})"

step "Migrating networking to systemd-networkd"
for f in /etc/network/interfaces /etc/dhcpcd.conf /etc/netplan; do backup_file "$f"; done
for svc in networking.service NetworkManager.service dhcpcd.service systemd-networkd-wait-online.service ifupdown-wait-online.service; do
  if systemctl is-enabled --quiet "$svc" 2>/dev/null; then remember_service "$svc"; try systemctl disable "$svc"; fi
done
if [[ -f /etc/network/interfaces ]]; then
  printf '# Network configuration is managed by Vixia (systemd-networkd).\n# Original saved in %s/etc/network/interfaces\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n' "$VIXIA_BACKUP" >/etc/network/interfaces
fi
"$VIXIA_BIN" apply --write-only >>"$VIXIA_LOG" 2>&1 || die "writing the initial system configuration failed"
ok "interfaces, firewall and services configuration written (active after reboot)"
