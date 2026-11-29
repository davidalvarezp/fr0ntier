#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# fr0ntier installer - shared helpers.
# Author: dap <mail@davidalvarezp.com> - https://davidalvarezp.com - AGPL-3.0

# Exported so every install.d step (and anything they run) sees the same paths.
export FR0NTIER_PREFIX="${FR0NTIER_PREFIX:-/usr/local}"
export FR0NTIER_BIN="${FR0NTIER_PREFIX}/bin/fr0ntier"
export FR0NTIER_ETC="/etc/fr0ntier"
export FR0NTIER_STATE="/var/lib/fr0ntier"
export FR0NTIER_BACKUP="${FR0NTIER_STATE}/install-backup"
export FR0NTIER_LOG="${FR0NTIER_LOG:-/var/log/fr0ntier-install.log}"
export FR0NTIER_REPO="davidalvarezp/fr0ntier"

if [[ -t 1 ]]; then
  C_G=$'\e[1;32m'; C_D=$'\e[0;32m'; C_Y=$'\e[1;33m'; C_R=$'\e[1;31m'; C_B=$'\e[1m'; C_M=$'\e[2m'; C_0=$'\e[0m'
else
  C_G=''; C_D=''; C_Y=''; C_R=''; C_B=''; C_M=''; C_0=''
fi

log()   { printf '%s\n' "$*" >>"$FR0NTIER_LOG"; }
info()  { printf '%s[·]%s %s\n' "$C_D" "$C_0" "$*"; log "INFO $*"; }
ok()    { printf '%s[✓]%s %s\n' "$C_G" "$C_0" "$*"; log "OK   $*"; }
warn()  { printf '%s[!]%s %s\n' "$C_Y" "$C_0" "$*" >&2; log "WARN $*"; }
die()   { printf '%s[✗]%s %s\n' "$C_R" "$C_0" "$*" >&2; log "FAIL $*"; exit 1; }
step()  { printf '\n%s==>%s %s%s%s\n' "$C_G" "$C_0" "$C_B" "$*" "$C_0"; log "STEP $*"; }

# run CMD... - run a command, logging its output; abort on failure.
run() {
  log "RUN  $*"
  if ! "$@" >>"$FR0NTIER_LOG" 2>&1; then
    die "command failed: $* (see $FR0NTIER_LOG)"
  fi
}

# try CMD... - run a command, ignore failures.
try() { log "TRY  $*"; "$@" >>"$FR0NTIER_LOG" 2>&1 || true; }

has() { command -v "$1" >/dev/null 2>&1; }

# ask VAR "question" "default" - interactive prompt honouring --yes.
ask() {
  local __var="$1" q="$2" def="${3:-}" ans=""
  if [[ "${FR0NTIER_YES:-0}" == "1" || ! -t 0 ]]; then
    printf -v "$__var" '%s' "$def"; return
  fi
  read -r -p "$(printf '%s?%s %s %s[%s]%s: ' "$C_G" "$C_0" "$q" "$C_M" "$def" "$C_0")" ans || true
  printf -v "$__var" '%s' "${ans:-$def}"
}

# confirm "question" [default y|n]
confirm() {
  local a; ask a "$1 (y/n)" "${2:-y}"
  [[ "$a" =~ ^[YySs] ]]
}

# backup_file PATH - keep a copy of a system file before fr0ntier touches it.
backup_file() {
  local f="$1"
  [[ -e "$f" ]] || return 0
  mkdir -p "${FR0NTIER_BACKUP}$(dirname "$f")"
  [[ -e "${FR0NTIER_BACKUP}${f}" ]] || cp -a "$f" "${FR0NTIER_BACKUP}${f}"
}

# remember_service UNIT - record that a service was enabled before install.
remember_service() {
  local u="$1"
  if systemctl is-enabled "$u" >/dev/null 2>&1; then
    mkdir -p "$FR0NTIER_BACKUP"
    grep -qx "$u" "$FR0NTIER_BACKUP/services-enabled" 2>/dev/null || echo "$u" >>"$FR0NTIER_BACKUP/services-enabled"
  fi
}

fr0ntier_arch() {
  case "$(uname -m)" in
    aarch64|arm64) echo arm64 ;;
    x86_64|amd64)  echo amd64 ;;
    armv7l|armv6l) echo armv7 ;;
    *) uname -m ;;
  esac
}

# fr0ntier_edition - release edition for this machine: arm (arm64) or x64 (amd64).
# Both editions are built from the same source; only the binary differs.
fr0ntier_edition() {
  case "$(fr0ntier_arch)" in
    arm64) echo arm ;;
    amd64) echo x64 ;;
    *) echo unsupported ;;
  esac
}

banner() {
  local ed
  case "$(fr0ntier_edition)" in arm) ed="ARM edition" ;; x64) ed="x64 edition" ;; *) ed="$(uname -m)" ;; esac
  cat <<EOF
${C_G}
   ███████╗██████╗  ██████╗ ███╗   ██╗████████╗██╗███████╗██████╗
   ██╔════╝██╔══██╗██╔═████╗████╗  ██║╚══██╔══╝██║██╔════╝██╔══██╗
   █████╗  ██████╔╝██║██╔██║██╔██╗ ██║   ██║   ██║█████╗  ██████╔╝
   ██╔══╝  ██╔══██╗████╔╝██║██║╚██╗██║   ██║   ██║██╔══╝  ██╔══██╗
   ██║     ██║  ██║╚██████╔╝██║ ╚████║   ██║   ██║███████╗██║  ██║
   ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚═╝╚══════╝╚═╝  ╚═╝${C_0}
   ${C_B}Lightweight next-generation firewall${C_0} · ${ed}
   ${C_M}v${FR0NTIER_VERSION:-?} | By dap (davidalvarezp.com) · AGPL-3.0${C_0}
EOF
}
