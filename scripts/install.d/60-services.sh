#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
# Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.
# 60 - systemd units, CLI helpers, MOTD.
step "Services"

install -m 0644 "$FR0NTIER_SRC"/packaging/systemd/*.service "$FR0NTIER_SRC"/packaging/systemd/*.timer /etc/systemd/system/
install -d -m 0755 /usr/lib/fr0ntier /etc/fr0ntier/nginx /etc/fr0ntier/acme
install -m 0755 "$FR0NTIER_SRC/packaging/acme/acme-hook.sh" /usr/lib/fr0ntier/acme-hook.sh
install -d -m 0755 /var/lib/fr0ntier/proxy /var/lib/fr0ntier/proxy/tmp /var/lib/fr0ntier/acme /var/lib/fr0ntier/acme/webroot /var/log/fr0ntier
install -d -m 0700 /var/lib/fr0ntier/proxy/certs /var/lib/fr0ntier/acme/certs /var/lib/fr0ntier/acme/accounts
install -m 0644 "$FR0NTIER_SRC/packaging/nftables/failsafe.nft" /usr/share/fr0ntier/failsafe.nft
install -m 0755 "$FR0NTIER_SRC/packaging/misc/motd.sh" /etc/update-motd.d/90-fr0ntier 2>/dev/null || true
install -m 0755 "$FR0NTIER_SRC/uninstall.sh" /usr/share/fr0ntier/uninstall.sh
cp -f "$FR0NTIER_SRC/VERSION" /usr/share/fr0ntier/VERSION
install -m 0644 "$FR0NTIER_SRC/LICENSE" "$FR0NTIER_SRC/NOTICE" /usr/share/fr0ntier/
# A copy of this installer: used by the first-boot setup of the images and by
# the updater to roll back to the installed version if an update fails.
rm -rf /usr/share/fr0ntier/installer.new
install -d -m 0755 /usr/share/fr0ntier/installer.new
cp -r "$FR0NTIER_SRC"/{install.sh,uninstall.sh,VERSION,LICENSE,NOTICE,scripts,packaging} /usr/share/fr0ntier/installer.new/
rm -f /usr/share/fr0ntier/installer.new/packaging/keys/*.go
rm -rf /usr/share/fr0ntier/installer
mv /usr/share/fr0ntier/installer.new /usr/share/fr0ntier/installer
[[ "$FR0NTIER_IMAGE" == 1 ]] || run systemctl daemon-reload
for u in fr0ntier-firewall.service systemd-networkd.service fr0ntier-dns.service fr0ntier.service; do run systemctl enable "$u"; done
if [[ "$FR0NTIER_IMAGE" == 1 ]]; then
  # images: the first boot detects the network ports and creates the configuration
  install -m 0755 "$FR0NTIER_SRC/packaging/image/firstboot.sh" /usr/lib/fr0ntier/firstboot.sh
  install -m 0755 "$FR0NTIER_SRC/packaging/image/install-to-disk.sh" /usr/lib/fr0ntier/install-to-disk.sh
  install -m 0644 "$FR0NTIER_SRC/packaging/image/fr0ntier-firstboot.service" /etc/systemd/system/
  run systemctl enable fr0ntier-firstboot.service
fi
ok "units installed and enabled"

if [[ "$FR0NTIER_UPGRADE" == 1 ]]; then
  info "restarting fr0ntier services"
  try systemctl restart fr0ntier-dns
  run systemctl restart fr0ntier
  sleep 2
  systemctl is-active --quiet fr0ntier && ok "fr0ntier is running" || warn "fr0ntier did not start: journalctl -u fr0ntier"
fi
