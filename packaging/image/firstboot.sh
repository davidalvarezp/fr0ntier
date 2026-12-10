#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
#
# First boot of a fr0ntier image (fr0ntier-firstboot.service): grow the root
# filesystem, read the optional settings, detect the network ports, create the
# configuration and the credentials, then reboot once so the ports get their
# fr0ntier names. Runs only while /etc/fr0ntier/running.json does not exist.
set -uo pipefail
umask 022

SRC=/usr/share/fr0ntier/installer
export FR0NTIER_SRC="$SRC"
export FR0NTIER_LOG=/var/log/fr0ntier-firstboot.log
FR0NTIER_VERSION="$(tr -d '[:space:]' <"$SRC/VERSION")"
export FR0NTIER_VERSION
# shellcheck source=../../scripts/lib/common.sh
source "$SRC/scripts/lib/common.sh"
: >"$FR0NTIER_LOG"
chmod 600 "$FR0NTIER_LOG"
# any failure leaves running.json missing, so the setup runs again at the next boot
trap 'rc=$?; (( rc == 0 )) || warn "first boot setup failed - see $FR0NTIER_LOG; log in as root and run: bash /usr/lib/fr0ntier/firstboot.sh"' EXIT

step "fr0ntier v${FR0NTIER_VERSION}: first boot setup"

# ---------------------------------------------------------------- settings
# Optional KEY=VALUE file: on the boot partition of the Raspberry Pi image, or
# written by the installer of the ISO. Only known keys are read (never sourced).
declare -A S=()
SEED=""
for f in /boot/firmware/fr0ntier-setup.txt /etc/fr0ntier-setup.conf; do
  [[ -f "$f" ]] && { SEED="$f"; break; }
done
if [[ -n "$SEED" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*# || "$line" != *=* ]] && continue
    k="${line%%=*}"; k="${k//[[:space:]]/}"; v="${line#*=}"
    case "$k" in
      PRESET|HOSTNAME|TIMEZONE|LAN_ADDR|ADMIN_PASSWORD|ROOT_PASSWORD|SSH_KEY|ADMIN_PASSWORD_SET|ROOT_PASSWORD_SET) S[$k]="$v" ;;
    esac
  done <"$SEED"
  info "settings read from $SEED"
fi
setting() { local k="$1" d="${2:-}"; if [[ -n "${S[$k]+x}" && -n "${S[$k]}" ]]; then printf '%s' "${S[$k]}"; else printf '%s' "$d"; fi; }

randpw() {
  local p
  p="$(LC_ALL=C tr -dc 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789' </dev/urandom | head -c 16)"
  printf '%s-%s-%s-%s7a' "${p:0:4}" "${p:4:4}" "${p:8:4}" "${p:12:4}"
}

# ---------------------------------------------------------------- disk
root_dev="$(findmnt -no SOURCE / || true)"
if [[ "$root_dev" == /dev/* ]] && has growpart; then
  part="$(basename "$root_dev")"
  disk="$(lsblk -no PKNAME "$root_dev" 2>/dev/null | head -1)"
  num="$(cat "/sys/class/block/$part/partition" 2>/dev/null || true)"
  if [[ -n "$disk" && -n "$num" ]]; then
    # a GPT image written to a bigger disk: move the backup header to the end first
    [[ "$(lsblk -dno PTTYPE "/dev/$disk" 2>/dev/null)" == gpt ]] && sfdisk --relocate gpt-bak-std "/dev/$disk" >>"$FR0NTIER_LOG" 2>&1
    if growpart "/dev/$disk" "$num" >>"$FR0NTIER_LOG" 2>&1; then
      resize2fs "$root_dev" >>"$FR0NTIER_LOG" 2>&1 && ok "root filesystem extended to the whole disk"
    fi
  fi
fi

# ---------------------------------------------------------------- accounts
[[ -f /etc/ssh/ssh_host_ed25519_key ]] || { ssh-keygen -A >>"$FR0NTIER_LOG" 2>&1 && ok "new SSH host keys"; }

root_pw="$(setting ROOT_PASSWORD)"
show_root=0
if [[ -z "$root_pw" && "$(setting ROOT_PASSWORD_SET 0)" != 1 ]]; then
  root_pw="$(randpw)"; show_root=1
fi
if [[ -n "$root_pw" ]]; then
  printf 'root:%s\n' "$root_pw" | chpasswd && ok "console password of root set"
fi
key="$(setting SSH_KEY)"
if [[ -n "$key" ]]; then
  install -d -m 0700 /root/.ssh
  printf '%s\n' "$key" >>/root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
  ok "SSH key added for root"
fi

# ---------------------------------------------------------------- network
# wait for the network drivers (USB adapters on the Raspberry Pi take a moment)
udevadm settle --timeout=30 >/dev/null 2>&1 || true
neth=0
for p in /sys/class/net/*; do
  [[ -e "$p/device" && ! -d "$p/wireless" && ! -d "$p/phy80211" ]] && neth=$((neth + 1))
done
preset="$(setting PRESET)"
if [[ -z "$preset" ]]; then
  if (( neth >= 2 )); then preset=router; else preset=mgmt; fi
fi
case "$preset" in router|mgmt|wifi-lan|wg-wan) ;; *) warn "unknown PRESET=$preset - using mgmt"; preset=mgmt ;; esac
if [[ "$preset" == router && $neth -lt 2 ]]; then
  warn "the router preset needs two ethernet ports, found $neth - using mgmt"; preset=mgmt
fi
info "$neth ethernet port(s) - preset: $preset"

admin_pw="$(setting ADMIN_PASSWORD)"
show_admin=1
[[ -n "$admin_pw" ]] && show_admin=0
lan_addr="$(setting LAN_ADDR 192.168.10.1/24)"
export FR0NTIER_YES=1 FR0NTIER_UPGRADE=0 FR0NTIER_IMAGE=0 FR0NTIER_REINIT=0 FR0NTIER_SKIP_PKGS=1
export FR0NTIER_PRESET="$preset" FR0NTIER_MGMT_IF="" FR0NTIER_LAN_ADDR="$lan_addr"
export FR0NTIER_HOSTNAME
FR0NTIER_HOSTNAME="$(setting HOSTNAME fr0ntier)"
export FR0NTIER_TZ
FR0NTIER_TZ="$(setting TIMEZONE UTC)"
export FR0NTIER_ADMIN_PW="$admin_pw" FR0NTIER_NO_WAN_ADMIN=1
# shellcheck source=../../scripts/install.d/50-network.sh
source "$SRC/scripts/install.d/50-network.sh"

# ---------------------------------------------------------------- console notice
url="https://\\4:8443"
[[ "$preset" == router || "$preset" == wifi-lan ]] && url="https://${lan_addr%/*}:8443 (from the LAN port)"
install -d -m 0755 /etc/issue.d
cat >/etc/issue.d/fr0ntier.issue <<ISSUE

  fr0ntier v${FR0NTIER_VERSION} - lightweight next-generation firewall
  Web interface : ${url}
  Rescue menu   : log in as root and run 'fr0ntier console'

ISSUE
if (( show_admin || show_root )); then
  install -m 0600 /dev/null /etc/issue.d/fr0ntier-credentials.issue # agetty runs as root
  {
    echo "  Initial credentials (this notice disappears when the web password is changed):"
    (( show_admin )) && echo "    web   admin / ${FR0NTIER_ADMIN_PASS}   (must be changed at the first login)"
    (( show_root )) && echo "    root  ${root_pw}   (console only; change it with 'passwd')"
    echo
  } >/etc/issue.d/fr0ntier-credentials.issue
fi
(( show_root )) && printf 'root console password: %s\n' "$root_pw" >>/root/fr0ntier-credentials.txt

# ---------------------------------------------------------------- clean up
if [[ "$SEED" == /boot/firmware/* ]]; then
  cp -f "$SRC/packaging/image/fr0ntier-setup.txt" "$SEED" 2>/dev/null || rm -f "$SEED"
elif [[ -n "$SEED" ]]; then
  rm -f "$SEED"
fi
trap - EXIT
ok "first boot setup done - rebooting once to apply the network configuration"
sync
systemctl --no-block reboot
