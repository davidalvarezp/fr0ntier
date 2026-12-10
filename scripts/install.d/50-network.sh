#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 50 - detect network hardware, name ports and create the first configuration.
[[ "$FR0NTIER_UPGRADE" == 1 || "$FR0NTIER_IMAGE" == 1 ]] && return 0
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
[[ -n "$FR0NTIER_MGMT_IF" ]] && def_if="$FR0NTIER_MGMT_IF"
nics="" ; mgmt_name="" ; i=1 ; w=1
printf '\n  %-10s %-10s %-19s %s\n' "KERNEL" "FR0NTIER" "MAC" "BUS"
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
export FR0NTIER_MGMT_IP="${cur_ip:-<firewall-ip>}"
info "management: ${def_if:-?} → ${mgmt_name} (${mgmt_mode}${mgmt_addr:+ $mgmt_addr})"

if [[ -z "$FR0NTIER_PRESET" ]]; then
  echo "  Presets:"
  echo "    mgmt      keep current addressing, management access only (safe, configure the rest in the web UI)"
  echo "    router    port1 = WAN (DHCP) · port2 = LAN ${FR0NTIER_LAN_ADDR} with DHCP/DNS"
  echo "    wifi-lan  ethernet = WAN (DHCP) · Wi-Fi = LAN access point"
  echo "    wg-wan    ethernet = LAN · WireGuard tunnel to a VPS = WAN"
  ask FR0NTIER_PRESET "Initial preset" "mgmt"
fi
case "$FR0NTIER_PRESET" in mgmt|router|wifi-lan|wg-wan) ;; *) die "unknown preset: $FR0NTIER_PRESET" ;; esac
if [[ "$FR0NTIER_PRESET" == "router" && "$mgmt_name" != "port1" ]]; then
  warn "router preset uses the management interface ($mgmt_name) as WAN"
fi
[[ -n "$FR0NTIER_HOSTNAME" ]] || ask FR0NTIER_HOSTNAME "Hostname" "fr0ntier"
[[ -n "$FR0NTIER_TZ" ]] || FR0NTIER_TZ="$(timedatectl show -p Timezone --value 2>/dev/null || echo UTC)"

args=(init --preset "$FR0NTIER_PRESET" --nics "$nics" --mgmt-if "$mgmt_name" --mgmt-mode "$mgmt_mode"
      --lan-addr "$FR0NTIER_LAN_ADDR" --hostname "$FR0NTIER_HOSTNAME" --timezone "$FR0NTIER_TZ" --json)
[[ "$mgmt_mode" == "static" ]] && args+=(--mgmt-addr "$mgmt_addr" --mgmt-gw "$mgmt_gw")
[[ -n "$FR0NTIER_ADMIN_PW" ]] && args+=(--admin-password "$FR0NTIER_ADMIN_PW")
# Administration is only allowed from private networks by default; keep the
# address this installer is driven from (SSH) so a remote install never locks
# the administrator out.
admin_ip="${SSH_CLIENT:-}"; admin_ip="${admin_ip%% *}"
[[ -n "$admin_ip" ]] || admin_ip="$(who -m 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F:.]*\)).*/\1/p')"
if [[ "$admin_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  args+=(--trust "${admin_ip}/32")
elif [[ "$admin_ip" == *:* ]]; then
  args+=(--trust "${admin_ip}/128")
fi
[[ "${FR0NTIER_NO_WAN_ADMIN:-0}" == 1 ]] && args+=(--no-wan-admin)
[[ "$FR0NTIER_REINIT" == 1 ]] && args+=(--force)
out="$("$FR0NTIER_BIN" "${args[@]}")" || die "fr0ntier init failed: $out"
FR0NTIER_ADMIN_USER="$(sed -n 's/.*"user":"\([^"]*\)".*/\1/p' <<<"$out")"
FR0NTIER_ADMIN_PASS="$(sed -n 's/.*"password":"\([^"]*\)".*/\1/p' <<<"$out")"
export FR0NTIER_ADMIN_USER FR0NTIER_ADMIN_PASS
umask 077
printf 'fr0ntier web UI: https://%s:8443\nuser: %s\npassword: %s\n(change it at first login, then delete this file)\n' "$FR0NTIER_MGMT_IP" "$FR0NTIER_ADMIN_USER" "$FR0NTIER_ADMIN_PASS" >/root/fr0ntier-credentials.txt
umask 022
ok "initial configuration created (preset ${FR0NTIER_PRESET})"
info "administration (HTTPS/SSH) is allowed from private networks${admin_ip:+ and from $admin_ip} - edit System > Settings > Administration > Trusted hosts"

step "Migrating networking to systemd-networkd"
for f in /etc/network/interfaces /etc/dhcpcd.conf /etc/netplan; do backup_file "$f"; done
for svc in networking.service NetworkManager.service dhcpcd.service systemd-networkd-wait-online.service ifupdown-wait-online.service; do
  if systemctl is-enabled --quiet "$svc" 2>/dev/null; then remember_service "$svc"; try systemctl disable "$svc"; fi
done
if [[ -f /etc/network/interfaces ]]; then
  printf '# Network configuration is managed by fr0ntier (systemd-networkd).\n# Original saved in %s/etc/network/interfaces\nsource /etc/network/interfaces.d/*\nauto lo\niface lo inet loopback\n' "$FR0NTIER_BACKUP" >/etc/network/interfaces
fi
"$FR0NTIER_BIN" apply --write-only >>"$FR0NTIER_LOG" 2>&1 || die "writing the initial system configuration failed"
ok "interfaces, firewall and services configuration written (active after reboot)"
