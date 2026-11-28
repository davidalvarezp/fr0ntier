# Upgrade & uninstall

## Upgrade

```bash
cd ~/fr0ntier            # the directory you cloned
git pull
sudo ./install.sh --upgrade
```

The configuration, versions, metrics and logs are kept. The previous binary is saved
as `/var/lib/fr0ntier/backups/fr0ntier.previous`. Before upgrading, download a backup from
**System → Backup & Restore**.

## Roll back a bad upgrade

```bash
sudo install -m 0755 /var/lib/fr0ntier/backups/fr0ntier.previous /usr/local/bin/fr0ntier
sudo systemctl restart fr0ntier fr0ntier-dns
```

## Uninstall

```bash
sudo ./uninstall.sh          # keep /etc/fr0ntier and /var/lib/fr0ntier
sudo ./uninstall.sh --purge  # remove everything
sudo systemctl reboot
```

The uninstaller removes units, firewall tables and rendered files, restores the files
saved at install time (`/etc/network/interfaces`, resolver…) and re-enables the
services that were enabled before (networking, NetworkManager, systemd-resolved…).
