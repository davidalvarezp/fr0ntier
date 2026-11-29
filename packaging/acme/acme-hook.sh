#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# dehydrated hook: installs issued certificates for the reverse proxy and
# reloads nginx. Installed as /usr/lib/fr0ntier/acme-hook.sh.
set -euo pipefail
CERTS=/var/lib/fr0ntier/proxy/certs

deploy() { # DOMAIN KEYFILE CERTFILE FULLCHAINFILE CHAINFILE TIMESTAMP
  local key="$2" full="$4" name dst
  name=$(basename "$(dirname "$key")")   # dehydrated alias = proxy host name
  dst="$CERTS/$name"
  install -d -m 0700 "$dst"
  install -m 0600 "$key" "$dst/privkey.pem.new" && mv -f "$dst/privkey.pem.new" "$dst/privkey.pem"
  install -m 0644 "$full" "$dst/fullchain.pem.new" && mv -f "$dst/fullchain.pem.new" "$dst/fullchain.pem"
  logger -t fr0ntier-acme "certificate installed for $name ($1)"
  systemctl reload fr0ntier-proxy.service || true
}

case "${1:-}" in
  deploy_cert) shift; deploy "$@" ;;
  invalid_challenge) logger -t fr0ntier-acme -p user.warning "validation failed for $2: $3" ;;
  request_failure) logger -t fr0ntier-acme -p user.err "request failed ($2): $3" ;;
  *) ;;
esac
exit 0
