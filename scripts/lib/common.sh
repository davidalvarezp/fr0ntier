#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/vixia
# Additional terms (AGPL-3.0 section 7): keep the "Vixia | By dap" attribution - see NOTICE.
# Vixia installer - shared helpers.
# Author: dap <mail@davidalvarezp.com> - https://davidalvarezp.com - AGPL-3.0

VIXIA_PREFIX="${VIXIA_PREFIX:-/usr/local}"
VIXIA_BIN="${VIXIA_PREFIX}/bin/vixia"
VIXIA_ETC="/etc/vixia"
VIXIA_STATE="/var/lib/vixia"
VIXIA_BACKUP="${VIXIA_STATE}/install-backup"
VIXIA_LOG="${VIXIA_LOG:-/var/log/vixia-install.log}"
VIXIA_REPO="davidalvarezp/vixia"

if [[ -t 1 ]]; then
  C_G=$'\e[1;32m'; C_D=$'\e[0;32m'; C_Y=$'\e[1;33m'; C_R=$'\e[1;31m'; C_B=$'\e[1m'; C_M=$'\e[2m'; C_0=$'\e[0m'
else
  C_G=''; C_D=''; C_Y=''; C_R=''; C_B=''; C_M=''; C_0=''
fi

log()   { printf '%s\n' "$*" >>"$VIXIA_LOG"; }
info()  { printf '%s[·]%s %s\n' "$C_D" "$C_0" "$*"; log "INFO $*"; }
ok()    { printf '%s[✓]%s %s\n' "$C_G" "$C_0" "$*"; log "OK   $*"; }
warn()  { printf '%s[!]%s %s\n' "$C_Y" "$C_0" "$*" >&2; log "WARN $*"; }
die()   { printf '%s[✗]%s %s\n' "$C_R" "$C_0" "$*" >&2; log "FAIL $*"; exit 1; }
step()  { printf '\n%s==>%s %s%s%s\n' "$C_G" "$C_0" "$C_B" "$*" "$C_0"; log "STEP $*"; }

# run CMD... - run a command, logging its output; abort on failure.
run() {
  log "RUN  $*"
  if ! "$@" >>"$VIXIA_LOG" 2>&1; then
    die "command failed: $* (see $VIXIA_LOG)"
  fi
}

# try CMD... - run a command, ignore failures.
try() { log "TRY  $*"; "$@" >>"$VIXIA_LOG" 2>&1 || true; }

has() { command -v "$1" >/dev/null 2>&1; }

# ask VAR "question" "default" - interactive prompt honouring --yes.
ask() {
  local __var="$1" q="$2" def="${3:-}" ans=""
  if [[ "${VIXIA_YES:-0}" == "1" || ! -t 0 ]]; then
    printf -v "$__var" '%s' "$def"; return
  fi
  read -r -p "$(printf '%s?%s %s %s[%s]%s: ' "$C_G" "$C_0" "$q" "$C_M" "$def" "$C_0")" ans || true
  printf -v "$__var" '%s' "${ans:-$def}"
}
