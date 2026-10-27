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
